package dev.cbomatic.analyzers.dex

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.ReferenceType
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.dexbacked.raw.HeaderItem
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.iface.value.BooleanEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ByteEncodedValue
import com.android.tools.smali.dexlib2.iface.value.CharEncodedValue
import com.android.tools.smali.dexlib2.iface.value.EncodedValue
import com.android.tools.smali.dexlib2.iface.value.IntEncodedValue
import com.android.tools.smali.dexlib2.iface.value.LongEncodedValue
import com.android.tools.smali.dexlib2.iface.value.MethodEncodedValue
import com.android.tools.smali.dexlib2.iface.value.MethodHandleEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ShortEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import dev.cbomatic.analyzers.dex.sinks.SinkTable
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.BudgetExceeded
import dev.cbomatic.api.Location
import dev.cbomatic.api.WorkCounter

/** The file is not a DEX file dexlib2 can read. */
public class DexMalformedException(public val code: String) : RuntimeException(code)

/**
 * Builds a [DexIndex] (§4.2, §5.1.2). DEX 041 containers are walked section by section after every section header
 * is checked (`DEX-CONTAINER-BAD-SECTION`); unknown versions are read best-effort with the newest opcodes.
 * [onInstructions] receives instruction counts in batches of 1024 while each method is walked
 * (`checkpoint(DEX_INSTRUCTIONS)`).
 */
public object DexIndexer {
    public const val MALFORMED: String = "DEX-MALFORMED"
    public const val BAD_SECTION: String = "DEX-CONTAINER-BAD-SECTION"

    /** §5.5: DEX strings of at least 64 characters are material candidates. */
    public const val LONG_STRING: Int = 64
    private const val CONTAINER_VERSION = 41
    private const val CONTAINER_HEADER_SIZE = 0x78
    private const val NEWEST_KNOWN_VERSION = 41
    private const val CHECKPOINT_BATCH = 1024L
    private const val MAX_SUPERCLASSES = 64

    /** A method with a `const-string` containing one of these keeps all its `const-string`s for the pin scan (P11b). */
    private val PIN_PREFIXES = listOf("sha256/", "sha1/")

    /** Version digits of the magic `dex\n0NN\0`, or null if [b] is not DEX. */
    public fun version(b: ByteArray, at: Int = 0): Int? {
        if (b.size < at + 8) return null
        if (b[at] != 'd'.code.toByte() || b[at + 1] != 'e'.code.toByte() || b[at + 2] != 'x'.code.toByte() || b[at + 3] != '\n'.code.toByte() || b[at + 7] != 0.toByte()) return null
        val digits = String(b, at + 4, 3, Charsets.US_ASCII)
        return digits.toIntOrNull()
    }

    public fun isKnownVersion(v: Int): Boolean = HeaderItem.isSupportedDexVersion(v)

    /** Section header offsets; every header is checked before any section is parsed. */
    public fun sectionOffsets(b: ByteArray): List<Int> {
        val v0 = version(b) ?: throw DexMalformedException(MALFORMED)
        if (b.size < HeaderItem.ITEM_SIZE) throw DexMalformedException(MALFORMED)
        if (v0 < CONTAINER_VERSION || u32(b, HeaderItem.HEADER_SIZE_OFFSET) < CONTAINER_HEADER_SIZE) return listOf(0)
        val containerSize = u32(b, HeaderItem.CONTAINER_SIZE_OFFSET)
        if (containerSize != b.size.toLong()) throw DexMalformedException(BAD_SECTION)
        val offsets = mutableListOf<Int>()
        var offset = 0L
        while (offset < containerSize) {
            val at = offset.toInt()
            if (at + CONTAINER_HEADER_SIZE > b.size || version(b, at) == null) throw DexMalformedException(BAD_SECTION)
            val fileSize = u32(b, at + HeaderItem.FILE_SIZE_OFFSET)
            if (u32(b, at + HeaderItem.HEADER_OFFSET_OFFSET) != offset || fileSize < CONTAINER_HEADER_SIZE || offset + fileSize > containerSize) {
                throw DexMalformedException(BAD_SECTION)
            }
            offsets += at
            offset += fileSize
        }
        return offsets
    }

    /**
     * Unknown version (§5.1.2 best effort): read a copy whose version digits are the newest known version with the
     * same header layout: 041 for a container header (0x78 bytes), otherwise 039. dexlib2 reads the 041 container
     * fields whenever the version is 41 or higher, so the header size decides.
     */
    private fun bestEffort(bytes: ByteArray): ByteArray {
        if (bytes.size < HeaderItem.ITEM_SIZE) throw DexMalformedException(MALFORMED)
        val digits = if (u32(bytes, HeaderItem.HEADER_SIZE_OFFSET) >= CONTAINER_HEADER_SIZE) "041" else "039"
        return bytes.copyOf().also { b -> digits.forEachIndexed { i, c -> b[4 + i] = c.code.toByte() } }
    }

    private class Section(opcodes: Opcodes, buf: ByteArray, headerOffset: Int) : DexBackedDexFile(opcodes, buf, 0, false, headerOffset)

    /**
     * [constStepsPerMethod] is the A.5 per-method constant-tracking budget: a method that runs out keeps `Runtime`
     * arguments and is reported once through [onConstBudget] (not a unit failure). An `invoke-custom` call site that
     * cannot be read keeps its instruction without a name and goes to [onDamagedCallSite] (the calling method). Every tracking step also counts
     * through [onInstructions], so the unit's instruction budget bounds the whole pass (P07 owner decision 1).
     * [soleDex] says that no other DEX file of the input can write this file's static fields; only then, and only for a
     * file with one section, a static that is neither final nor private is a constant (C08). Libraries pass false.
     */
    public fun build(
        bytes: ByteArray,
        entry: String,
        constStepsPerMethod: Long = Long.MAX_VALUE,
        onConstBudget: (String) -> Unit = {},
        markers: List<String> = emptyList(),
        onTrackerFailure: (String) -> Unit = {},
        onDamagedCallSite: (String) -> Unit = {},
        soleDex: Boolean = false,
        onInstructions: (Long) -> Unit = {},
    ): DexIndex = build(bytes, entry, constStepsPerMethod, onConstBudget, markers, onTrackerFailure, onInstructions, onDamagedCallSite, soleDex) { it.track() }

    /**
     * [track] runs the constant tracker of one method (a seam for tests). An unexpected runtime exception there costs
     * only that method: its arguments stay runtime-determined and [onTrackerFailure] gets its symbol (FIX04); the DEX
     * file is kept.
     */
    internal fun build(
        bytes: ByteArray,
        entry: String,
        constStepsPerMethod: Long,
        onConstBudget: (String) -> Unit,
        markers: List<String>,
        onTrackerFailure: (String) -> Unit,
        onInstructions: (Long) -> Unit,
        onDamagedCallSite: (String) -> Unit = {},
        soleDex: Boolean = false,
        track: (ConstantTracker) -> Map<Int, ResolvedCall>?,
    ): DexIndex {
        val version = version(bytes) ?: throw DexMalformedException(MALFORMED)
        val data = if (isKnownVersion(version)) bytes else bestEffort(bytes)
        val offsets = sectionOffsets(data)
        val opcodes = Opcodes.forDexVersion(version(data) ?: NEWEST_KNOWN_VERSION)
        val acc = Accumulator(entry, offsets.size, soleDex && offsets.size == 1, constStepsPerMethod, onConstBudget, markers, onTrackerFailure, onDamagedCallSite, track)
        try {
            offsets.forEachIndexed { k, off -> acc.section(Section(opcodes, data, off), k, onInstructions) }
        } catch (e: DexMalformedException) {
            throw e
        } catch (e: BudgetExceeded) {
            throw e
        } catch (e: RuntimeException) {
            // dexlib2 reads lazily and throws unchecked exceptions on bad offsets or data.
            throw DexMalformedException(MALFORMED)
        }
        return acc.index(version)
    }

    private class Accumulator(
        private val entry: String,
        private val sectionCount: Int,
        /** No code that is not read here can write a static of this file (C08). */
        private val soleDex: Boolean,
        private val constSteps: Long,
        private val onConstBudget: (String) -> Unit,
        private val markers: List<String>,
        private val onTrackerFailure: (String) -> Unit,
        private val onDamagedCallSite: (String) -> Unit,
        private val track: (ConstantTracker) -> Map<Int, ResolvedCall>?,
    ) {
        val strings = sortedSetOf<String>()
        val types = sortedSetOf<String>()
        val classes = sortedMapOf<String, ClassInfo>()
        val callSites = mutableListOf<CallSite>()
        val arrays = mutableListOf<ArrayData>()
        val statics = mutableListOf<StaticConstant>()
        val instantiations = mutableListOf<Instantiation>()
        val enclosing = sortedMapOf<String, String>()
        val markerStrings = sortedSetOf(compareBy<MarkerString> { it.classType }.thenBy { it.value })
        val nativeMethods = sortedSetOf(compareBy<NativeMethod> { it.classType }.thenBy { it.name })
        val bodies = sortedMapOf<String, MethodBody>()
        val fieldReads = mutableListOf<FieldRead>()
        val lambdaSites = mutableListOf<LambdaSite>()
        private val callSiteGuard = CallSiteGuard()
        val longStrings = mutableListOf<StringUse>()
        val pinMethodStrings = mutableListOf<StringUse>()
        val classStats = sortedMapOf<String, ClassCodeStats>()
        val mergedLambdas = sortedMapOf<String, MergedLambda>()
        var methods = 0
        var codeBytes = 0L
        var instructions = 0L

        fun section(dex: DexBackedDexFile, k: Int, onInstructions: (Long) -> Unit) {
            val file = if (k == 0) entry else "$entry#$k"
            val sectionStart = callSites.size
            val tracked = mutableListOf<Pair<String, MethodImplementation>>()
            val clinits = mutableListOf<Pair<String, MethodImplementation>>()
            val sputs = HashMap<String, MutableList<String>>()
            val statics = HashMap<String, StaticValue>()
            val declared = HashMap<String, Int>() // static fields of this section → access flags
            val superclasses = HashMap<String, String?>()
            strings.addAll(dex.stringSection)
            types.addAll(dex.typeSection)
            for (c in dex.classes.sortedBy { it.type }) {
                classes[c.type] = ClassInfo(c.type, c.superclass, c.interfaces.sorted(), c.accessFlags)
                superclasses[c.type] = c.superclass
                c.annotations.firstOrNull { it.type == ENCLOSING_METHOD }?.elements?.firstOrNull { it.name == "value" }?.let { el ->
                    (el.value as? MethodEncodedValue)?.value?.let { m -> enclosing[c.type] = symbol(m.definingClass, m.name, m.parameterTypes.map { it.toString() }, m.returnType) }
                }
                for (f in c.staticFields) {
                    declared["${c.type}->${f.name}:${f.type}"] = f.accessFlags
                    if (AccessFlags.FINAL.isSet(f.accessFlags) || f.initialValue != null) {
                        constant(f.initialValue)?.let {
                            this.statics += StaticConstant(c.type, f.name, f.type, it)
                            statics["${c.type}->${f.name}:${f.type}"] = staticValue(f.initialValue!!)
                        }
                    }
                }
                var classMethods = 0
                var classConstMethods = 0
                val noSpace = sortedSetOf<String>()
                val merged = c.instanceFields.any { it.name == MergedLambdas.FIELD && it.type == "I" }
                var idParam: Int? = null
                val switches = sortedMapOf<String, Map<Int, BranchIds>>()
                for (m in c.methods) {
                    methods++
                    classMethods++
                    if (AccessFlags.NATIVE.isSet(m.accessFlags)) nativeMethods += NativeMethod(c.type, m.name)
                    val impl = m.implementation ?: continue
                    var hasConstString = false
                    var hasPinText = false
                    val methodStrings = mutableListOf<StringUse>()
                    val symbol = symbol(c.type, m.name, m.parameterTypes.map { it.toString() }, m.returnType)
                    val regs = Registers()
                    var hasSink = false
                    if (m.name == "<clinit>") clinits += symbol to impl
                    val params = m.parameterTypes.map { it.toString() }
                    if (MethodBody.isTrustShape(params, m.returnType) || MethodBody.isVerifyShape(params, m.returnType)) bodies[symbol] = MethodBody.of(impl)
                    if (merged) {
                        if (m.name == "<init>") idParam = idParam ?: MergedLambdas.idParam(c.type, impl, params)
                        else MergedLambdas.branches(c.type, impl, onInstructions)?.let { switches[symbol] = it }
                    }
                    codeBytes += impl.instructionsSize.toLong() * 2
                    val ctorRecords = mutableListOf<CtorRecord>()
                    var offset = 0
                    var pending = 0L
                    impl.instructions.forEachIndexed { i, insn ->
                        // Budget check inside the instruction loop, in batches (A.5; deterministic per unit).
                        if (++pending == CHECKPOINT_BATCH) {
                            onInstructions(pending)
                            pending = 0
                        }
                        instructions++
                        val op = insn.opcode
                        val loc = Location(file, symbol, offset.toLong())
                        if (insn is ArrayPayload) {
                            arrays += ArrayData(symbol, offset, insn.elementWidth, insn.arrayElements.map { it.toLong() })
                        } else if (op.referenceType == ReferenceType.METHOD || op.referenceType == ReferenceType.CALL_SITE) {
                            val site = invoke(insn, op.name, loc, i, regs)
                            if (site != null) {
                                callSites += site
                                regs.created(site)?.let { made -> regs.intArgs(site)?.let { ctorRecords += CtorRecord(made, it, offset) } }
                                regs.afterInvoke(site)
                                if (site.ownerType in SinkTable.TRACKED) hasSink = true
                            }
                        } else {
                            var made: Int? = null
                            if (op == Opcode.NEW_INSTANCE) ((insn as ReferenceInstruction).reference as? TypeReference)?.let {
                                instantiations += Instantiation(it.type, loc)
                                made = instantiations.lastIndex
                            }
                            if (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) {
                                val value = ((insn as ReferenceInstruction).reference as? StringReference)?.string
                                hasConstString = true
                                if (value != null && ' ' !in value) noSpace += value
                                if (value != null && markers.any { it in value }) markerStrings += MarkerString(c.type, value)
                                if (value != null && value.length >= LONG_STRING) longStrings += StringUse(value, loc)
                                if (value != null) {
                                    methodStrings += StringUse(value, loc)
                                    if (PIN_PREFIXES.any { it in value }) hasPinText = true
                                }
                            }
                            if (op.name.startsWith("sget")) {
                                ((insn as ReferenceInstruction).reference as? FieldReference)?.let { ConstantTracker.fieldKey(it) }
                                    ?.takeIf { it in TlsCodeDetector.WATCHED_FIELDS }?.let { fieldReads += FieldRead(it, loc) }
                            }
                            if (op.name.startsWith("sput")) ((insn as ReferenceInstruction).reference as? FieldReference)?.let { sputs.getOrPut(ConstantTracker.fieldKey(it)) { mutableListOf() } += symbol }
                            regs.after(insn, offset, made)
                        }
                        offset += insn.codeUnits
                    }
                    if (pending > 0) onInstructions(pending)
                    if (ctorRecords.isNotEmpty()) classIds(impl, ctorRecords)
                    if (hasSink) tracked += symbol to impl
                    if (hasConstString) classConstMethods++
                    if (hasPinText) pinMethodStrings += methodStrings
                }
                if (merged) mergedLambdas[c.type] = MergedLambda(idParam, switches)
                classStats.merge(c.type, ClassCodeStats(classMethods, classConstMethods, noSpace.toList())) { a, b ->
                    ClassCodeStats(a.methods + b.methods, a.constStringMethods + b.constStringMethods, (a.noSpaceStrings + b.noSpaceStrings).sorted().distinct())
                }
            }
            constants(statics, declared, superclasses, clinits, sputs, tracked, sectionStart, onInstructions)
        }

        /**
         * Int constants passed to constructors of new objects (TRI01-1 class ids): kept only when no branch target or
         * handler lies after the constant's definition up to the call, so the value holds on every path.
         */
        private fun classIds(impl: MethodImplementation, records: List<CtorRecord>) {
            val joins = MergedLambdas.joinPoints(impl)
            for (r in records) {
                val ints = r.ints.map { c -> c?.takeIf { joins.none { j -> j > c.at && j <= r.callAt } }?.value }
                if (ints.any { it != null }) instantiations[r.instantiation] = instantiations[r.instantiation].copy(ctorInts = ints)
            }
        }

        /** Appendix C steps 4 then 1–3, 5: static fields from `static_values` and single `<clinit>` stores, then each sink method. */
        private fun constants(
            statics: HashMap<String, StaticValue>,
            declared: Map<String, Int>,
            superclasses: Map<String, String?>,
            clinits: List<Pair<String, MethodImplementation>>,
            sputs: Map<String, List<String>>,
            tracked: List<Pair<String, MethodImplementation>>,
            sectionStart: Int,
            onInstructions: (Long) -> Unit,
        ) {
            if (tracked.isEmpty()) return
            // A store can name a subclass of the class that declares the field (C08).
            val writes = HashMap<String, MutableList<String>>()
            val unplaced = HashSet<String>() // name:type of stores whose declaring class is not in this file
            val aliased = HashSet<String>() // also stored under a subclass name, which clinitStores() keys separately
            for ((reference, writers) in sputs) {
                val field = declaration(reference, declared, superclasses)
                if (field == null) {
                    unplaced += reference.substringAfter("->")
                    continue
                }
                if (field != reference) aliased += field
                writes.getOrPut(field) { mutableListOf() } += writers
            }
            // Only a field that no unread code can overwrite is a constant; every other one stays TOP (C08).
            val trusted = declared.filter { (field, flags) ->
                (soleDex || AccessFlags.FINAL.isSet(flags) || AccessFlags.PRIVATE.isSet(flags)) && field.substringAfter("->") !in unplaced && field !in aliased
            }.keys
            statics.keys.retainAll(trusted)
            // A field written outside its own <clinit>, or more than once, is TOP.
            for ((field, writers) in writes) {
                val owner = field.substringBefore("->")
                if (writers.any { it != "$owner->$CLINIT" }) statics.remove(field)
            }
            for ((symbol, impl) in clinits) {
                val owner = symbol.substringBefore("->")
                var failed = false
                val stores = guarded(symbol, { failed = true }) { tracked(impl, statics, onInstructions) { it.clinitStores() } }
                if (stores == null) {
                    // After a failure the fields this <clinit> writes are no longer known constants.
                    if (failed) writes.filterValues { symbol in it }.keys.forEach { statics.remove(it) }
                    continue
                }
                for ((field, values) in stores) {
                    if (field !in trusted || field.substringBefore("->") != owner || writes[field].orEmpty().any { it != symbol }) continue
                    if (values.size == 1) statics[field] = values[0] else statics.remove(field)
                }
            }
            val position = HashMap<Pair<String, Int>, Int>()
            for (p in sectionStart until callSites.size) callSites[p].let { position[it.location.symbol!! to it.instructionIndex] = p }
            for ((symbol, impl) in tracked) {
                var failed = false
                var keyBits: Map<Int, Int> = emptyMap()
                var specs: Map<Int, ArgSet> = emptyMap()
                var spent = false // a second pass ran out of the step budget
                val resolved = guarded(symbol, { failed = true }) {
                    val parameters = PARAM.findAll(symbol.substringAfter('(').substringBefore(')')).map { it.value }.toList()
                    tracked(impl, statics, onInstructions, parameters) { t ->
                        // Same step budget as the tracker; when it runs out or fails, the key sizes stay unknown.
                        track(t)?.also { calls ->
                            keyBits = guarded(symbol) { KeySizePass(t, calls).run().also { spent = spent || it == null } }.orEmpty()
                            val pass = KeySpecPass(t, calls)
                            specs = guarded(symbol) { pass.run().also { spent = spent || it == null } } ?: pass.unknown()
                        }
                    }
                }
                if (resolved == null) {
                    if (!failed) onConstBudget(symbol)
                    continue
                }
                if (spent) onConstBudget(symbol)
                for ((index, call) in resolved) {
                    val p = position[symbol to index] ?: continue
                    callSites[p] = callSites[p].copy(resolvedArgs = call.args, argSources = call.sources, keyBits = keyBits[index])
                }
                // Also a call the tracker did not reach: it must not fall back to the straight-line origin.
                for ((index, set) in specs) position[symbol to index]?.let { callSites[it] = callSites[it].copy(firstParam = set) }
            }
        }

        /**
         * The static field of this section that [reference] writes: declared by the named class or by a superclass. Null
         * when the chain leaves the section first, or is longer than [MAX_SUPERCLASSES] (a cycle, or a hostile file).
         */
        private fun declaration(reference: String, declared: Map<String, Int>, superclasses: Map<String, String?>): String? {
            val member = reference.substringAfter("->")
            var type: String? = reference.substringBefore("->")
            repeat(MAX_SUPERCLASSES) {
                val field = "$type->$member"
                if (field in declared) return field
                type = superclasses[type] ?: return null
            }
            return null
        }

        /**
         * [run] for one method; an unexpected runtime exception (not a budget, not a malformed-file signal) gives null and
         * [onTrackerFailure], so one method never costs the whole DEX file (FIX04). Exception text is not kept (§11.4).
         */
        private fun <T> guarded(symbol: String, onFailure: () -> Unit = {}, run: () -> T?): T? = try {
            run()
        } catch (e: BudgetExceeded) {
            throw e
        } catch (e: DexMalformedException) {
            throw e
        } catch (e: RuntimeException) {
            onFailure()
            onTrackerFailure(symbol)
            null
        }

        /** Runs one tracker; every step counts against the unit budget (batched, remainder flushed at the end). */
        private fun <T> tracked(
            impl: MethodImplementation,
            statics: Map<String, StaticValue>,
            onInstructions: (Long) -> Unit,
            parameters: List<String> = emptyList(),
            run: (ConstantTracker) -> T,
        ): T {
            val counter = WorkCounter(constSteps)
            var pending = 0L
            val t = ConstantTracker(impl, HashMap(statics), SinkTable.TRACKED, callSiteGuard, parameters) {
                if (++pending == CHECKPOINT_BATCH) {
                    onInstructions(pending)
                    pending = 0
                }
                counter.add()
            }
            val result = run(t)
            if (pending > 0) onInstructions(pending)
            return result
        }

        private fun staticValue(v: EncodedValue): StaticValue = when (v) {
            is StringEncodedValue -> ConstantTracker.fromStaticValue(v.value, true)
            is BooleanEncodedValue -> ConstantTracker.fromStaticValue(if (v.value) "1" else "0", false)
            is CharEncodedValue -> ConstantTracker.fromStaticValue(v.value.code.toString(), false)
            else -> ConstantTracker.fromStaticValue(constant(v)!!, false)
        }

        private fun invoke(insn: Instruction, opName: String, loc: Location, index: Int, tracked: Registers): CallSite? {
            if (!opName.startsWith("invoke")) return null
            val kind = when {
                opName.startsWith("invoke-virtual") -> InvokeKind.VIRTUAL
                opName.startsWith("invoke-super") -> InvokeKind.SUPER
                opName.startsWith("invoke-direct") -> InvokeKind.DIRECT
                opName.startsWith("invoke-static") -> InvokeKind.STATIC
                opName.startsWith("invoke-interface") -> InvokeKind.INTERFACE
                opName.startsWith("invoke-polymorphic") -> InvokeKind.POLYMORPHIC
                opName.startsWith("invoke-custom") -> InvokeKind.CUSTOM
                else -> return null
            }
            val regs = when (insn) {
                is FiveRegisterInstruction -> listOf(insn.registerC, insn.registerD, insn.registerE, insn.registerF, insn.registerG).take(insn.registerCount)
                is RegisterRangeInstruction -> (insn.startRegister until insn.startRegister + insn.registerCount).toList()
                else -> emptyList()
            }
            // A call site is read lazily from file content: one that cannot be read keeps the instruction, without a name.
            return try {
                reference(insn, kind, regs, loc, index, tracked)
            } catch (e: RuntimeException) {
                if (kind != InvokeKind.CUSTOM) throw e
                onDamagedCallSite(loc.symbol!!)
                CallSite("<call-site>", "<damaged>", "()V", emptyList(), loc, kind, regs, index, emptyList())
            }
        }

        private fun reference(insn: Instruction, kind: InvokeKind, regs: List<Int>, loc: Location, index: Int, tracked: Registers): CallSite? {
            val ref = (insn as? ReferenceInstruction)?.reference ?: return null
            return when (ref) {
                is MethodReference -> {
                    val params = ref.parameterTypes.map { it.toString() }
                    CallSite(
                        ref.definingClass, ref.name, "(${params.joinToString("")})${ref.returnType}",
                        args(params, kind), loc, kind, regs, index, tracked.origins(regs, params, kind),
                    )
                }
                is CallSiteReference -> {
                    // Everything is read here, so damage is reported: the tracker only gives "unknown" for it.
                    callSiteGuard.readAll(ref)
                    val params = ref.methodProto.parameterTypes.map { it.toString() }
                    if ((ref.methodHandle.memberReference as? MethodReference)?.definingClass == LAMBDA_METAFACTORY) {
                        val impl = ((ref.extraArguments.getOrNull(1) as? MethodHandleEncodedValue)?.value?.memberReference as? MethodReference)
                            ?.let { symbol(it.definingClass, it.name, it.parameterTypes.map { p -> p.toString() }, it.returnType) }
                        lambdaSites += LambdaSite(ref.methodProto.returnType, ref.methodName, impl, loc)
                    }
                    CallSite(
                        "<call-site>", ref.methodName, "(${params.joinToString("")})${ref.methodProto.returnType}",
                        args(params, kind), loc, kind, regs, index, tracked.origins(regs, params, kind),
                    )
                }
                else -> null
            }
        }

        /** One [ArgValue.Runtime] per argument; the receiver counts for non-static calls. */
        private fun args(params: List<String>, kind: InvokeKind): List<ArgValue> {
            val receiver = if (kind == InvokeKind.STATIC || kind == InvokeKind.CUSTOM) 0 else 1
            return List(receiver + params.size) { ArgValue.Runtime }
        }

        private fun constant(v: EncodedValue?): String? = when (v) {
            is BooleanEncodedValue -> v.value.toString()
            is IntEncodedValue -> v.value.toString()
            is LongEncodedValue -> v.value.toString()
            is ShortEncodedValue -> v.value.toString()
            is ByteEncodedValue -> v.value.toString()
            is CharEncodedValue -> v.value.code.toString()
            is StringEncodedValue -> v.value
            else -> null
        }

        fun index(version: Int) = DexIndex(
            entry, version, sectionCount, strings.toList(), types.toList(), classes, callSites, arrays,
            statics.sortedWith(compareBy<StaticConstant> { it.classType }.thenBy { it.name }), methods, codeBytes, instructions,
            instantiations, enclosing, markerStrings.toList(), nativeMethods.toList(), bodies, fieldReads, lambdaSites, longStrings,
            classStats, pinMethodStrings, mergedLambdas,
        )
    }

    /** A constant int register value and the code-unit address that set it. */
    private class IntConst(val value: Long, val at: Int)

    /** The `<init>` call at [callAt] on the object of [instantiation], with its int constant arguments. */
    private class CtorRecord(val instantiation: Int, val ints: List<IntConst?>, val callAt: Int)

    private const val ENCLOSING_METHOD = "Ldalvik/annotation/EnclosingMethod;"
    private const val LAMBDA_METAFACTORY = "Ljava/lang/invoke/LambdaMetafactory;"
    private const val CLINIT = "<clinit>()V"
    private val INT_CONSTS = setOf(Opcode.CONST_4, Opcode.CONST_16, Opcode.CONST, Opcode.CONST_HIGH16)
    private val PARAM = Regex("\\[*(?:L[^;]+;|[ZBSCIJFDV])")

    private fun symbol(type: String, name: String, params: List<String>, ret: String) = "$type->$name(${params.joinToString("")})$ret"

    /** Straight-line object links per register for one method ([CallSite.argOrigins]). */
    private class Registers {
        private val origin = HashMap<Int, Int>()
        private val pendingNew = HashSet<Int>()
        private var lastInvoke: Int? = null

        /** Register → index of the [Instantiation] whose object it holds before `<init>`. */
        private val newIndex = HashMap<Int, Int>()

        /** Register → int constant (`const/4`, `const/16`, `const`, `const/high16`), straight-line. */
        private val ints = HashMap<Int, IntConst>()

        /** The instantiation a `<init>` call on a fresh `new-instance` object initialises, or null. */
        fun created(site: CallSite): Int? {
            val receiver = site.argRegisters.firstOrNull() ?: return null
            if (site.kind != InvokeKind.DIRECT || site.methodName != "<init>" || receiver !in pendingNew) return null
            return newIndex[receiver]
        }

        /** Per declared parameter of [site]: the int constant in its register (int parameters only); null if none is known. */
        fun intArgs(site: CallSite): List<IntConst?>? {
            val params = PARAM.findAll(site.descriptor.substringAfter('(').substringBefore(')')).map { it.value }.toList()
            if ("I" !in params) return null
            var r = 1
            return params.map { p ->
                val reg = site.argRegisters.getOrNull(r)
                r += if (p == "J" || p == "D") 2 else 1
                if (p == "I" && reg != null) ints[reg] else null
            }
        }

        /** First register of each argument (wide `J`/`D` parameters take two registers). */
        fun origins(regs: List<Int>, params: List<String>, kind: InvokeKind): List<Int?> {
            val firsts = mutableListOf<Int?>()
            var r = 0
            if (kind != InvokeKind.STATIC && kind != InvokeKind.CUSTOM) firsts += regs.getOrNull(r++)
            for (p in params) {
                firsts += regs.getOrNull(r)
                r += if (p == "J" || p == "D") 2 else 1
            }
            return firsts.map { reg -> reg?.let { origin[it] } }
        }

        fun afterInvoke(site: CallSite) {
            val receiver = site.argRegisters.firstOrNull()
            if (site.kind == InvokeKind.DIRECT && site.methodName == "<init>" && receiver != null && receiver in pendingNew) {
                pendingNew -= receiver
                origin[receiver] = site.instructionIndex
            }
            lastInvoke = site.instructionIndex
        }

        /** [at] is the instruction's code-unit address; [made] the [Instantiation] index of a `new-instance`. */
        fun after(insn: Instruction, at: Int, made: Int?) {
            val op = insn.opcode
            val a = (insn as? OneRegisterInstruction)?.registerA
            if (a != null && op.setsRegister()) {
                ints.remove(a)
                if (op.setsWideRegister()) ints.remove(a + 1)
                if (op in INT_CONSTS && insn is NarrowLiteralInstruction) ints[a] = IntConst(insn.narrowLiteral.toLong(), at)
            }
            when {
                op == Opcode.MOVE_RESULT_OBJECT && a != null -> set(a, lastInvoke)
                op == Opcode.NEW_INSTANCE && a != null -> {
                    set(a, null)
                    pendingNew += a
                    if (made != null) newIndex[a] = made
                }
                (op == Opcode.MOVE_OBJECT || op == Opcode.MOVE_OBJECT_FROM16 || op == Opcode.MOVE_OBJECT_16) && insn is TwoRegisterInstruction -> {
                    val from = insn.registerB
                    set(insn.registerA, origin[from])
                    if (from in pendingNew) pendingNew += insn.registerA
                }
                op == Opcode.CHECK_CAST -> Unit
                a != null && op.setsRegister() -> {
                    set(a, null)
                    if (op.setsWideRegister()) set(a + 1, null)
                }
            }
            lastInvoke = null
        }

        private fun set(reg: Int, value: Int?) {
            pendingNew -= reg
            newIndex -= reg
            if (value == null) origin.remove(reg) else origin[reg] = value
        }
    }

    private fun u32(b: ByteArray, at: Int): Long = (0 until 4).sumOf { (b[at + it].toLong() and 0xff) shl (8 * it) }
}

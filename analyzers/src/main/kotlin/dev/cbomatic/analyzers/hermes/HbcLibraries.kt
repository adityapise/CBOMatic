package dev.cbomatic.analyzers.hermes

/** What a call calls: [names] are read one after the other from the main object of [library], as its documentation writes them. */
internal data class HbcLibraryName(val library: String, val names: List<String>)

/** A call of [name] by the app. */
internal class HbcLibraryCall(val name: HbcLibraryName, val kind: HbcCallKind)

/**
 * Which modules of a file are files of crypto-js, node-forge or jsencrypt, and which calls go into them. A wrong answer is
 * worse than none:
 * - A module is a file of a library only if its code is the same ([HbcModules.codePrint]) and it requires the same files, and
 *   these theirs. A small file that requires nothing counts only if a larger one of the library requires it.
 * - A call counts only if every module it can lead to is such a file and all give the same name.
 * - It does not count if other code writes to what it calls, or to an object on the way there ([isChanged]).
 *
 * All writes and calls are looked at once, when this is made; the work is part of what [HbcModules] allows for questions.
 */
internal class HbcLibraries(file: HbcFile, private val modules: HbcModules, known: List<HbcLibraryFile> = HbcLibraryFile.bundled) {
    private val byPath = known.associateBy { it.path }

    /** The library file that each module is. */
    val files: Map<Int, HbcLibraryFile> = find(file.version, known)

    /** What other code does to one library. The names are [plain]. */
    private class Uses {
        /** The names that are written to. A null at the end can be any; the empty list is the whole library. */
        val written = HashSet<List<String?>>()

        /** The keys that are written to an object that is not known, in a module that uses the library. */
        val unknown = HashSet<String>()

        /** The names of what goes where it is not followed, to a function or into an object: other code may change them. */
        val handedOn = HashSet<List<String>>()
    }

    private val uses = HashMap<String, Uses>()

    /** The keys that are written to a file which may be part of a library, but was not recognised; null can be any. */
    private val unknownFiles = HashSet<String?>()
    private val required = HashMap<Int, Set<String>>()
    private val made = HashMap<Int, Set<Int>>()
    private val exports = HashMap<Int, Set<HbcLibraryName>>()

    /** A place in the code: [index] is the offset of a call, or what tells it from others of its kind. */
    data class Place(val function: Int, val by: HbcBody.HeldBy, val index: Int)

    private val lost = java.util.TreeMap<String, HashSet<Place>>()

    /** The functions that only give an export which is followed: `export { AES } from "crypto-js"`. */
    private val getters = HashSet<Int>()

    /** All calls of the app that call one thing of one library, also if it [isChanged], in an order that depends on the file alone. */
    val calls = LinkedHashMap<Place, HbcLibraryCall>()

    /** The places of the `new JSEncrypt` of which a method is called that does more than set a key. */
    val usedObjects = HashSet<Place>()

    /** The work was over the limit: no call is named. */
    val isOverLimit: Boolean = files.isNotEmpty() && (modules.isHeldLost || !look())

    /**
     * Of each library, how many places lead out of what is followed: a part of it is given to a function, put into an object
     * or returned, a JSEncrypt object leaves the function that makes it, or [leaveOut].
     */
    val notFollowed: Map<String, Int> get() = if (isOverLimit) emptyMap() else lost.mapValues { it.value.size }

    /** The call at [place] goes into [library] and is not reported: other code may have changed it, or there is no rule. */
    fun leaveOut(library: String, place: Place) = lose(library, place)

    /** The places that [notFollowed] counts. */
    val places: Set<Place> get() = lost.values.flatten().toSet()

    /** A call of [name] that says nothing about an algorithm: encodings, byte arrays, `new JSEncrypt` and setting its key. */
    fun isHarmless(name: HbcLibraryName): Boolean = when (name.library) {
        CRYPTO_JS -> name.names.firstOrNull() in FORMS || name.names.firstOrNull() == "lib" && name.names.getOrNull(1) in DATA
        FORGE -> name.names.firstOrNull() == "util"
        else -> isType(name) || name.names.size == 2 && name.names[0] == TYPE && name.names[1] in SETTERS
    }

    private fun find(version: Int, known: List<HbcLibraryFile>): Map<Int, HbcLibraryFile> {
        val byPrint = known.groupBy { it.prints[version] }
        val can = HashMap<Int, List<HbcLibraryFile>>()
        for (id in modules.modules) byPrint[modules.codePrint(id) ?: continue]?.let { can[id] = it }
        val requires = can.keys.associateWith { modules.dependencies(it) }
        val users = HashMap<Int, MutableList<Int>>()
        for ((id, all) in requires) for (other in all.orEmpty()) users.getOrPut(other) { ArrayList() } += id
        // Whoever requires a module that is dropped is looked at again.
        val open = ArrayDeque(can.keys.sorted())
        while (open.isNotEmpty()) {
            val id = open.removeFirst()
            val files = can[id] ?: continue
            val dependencies = requires[id]
            val left = files.filter { file ->
                dependencies != null && dependencies.size == file.requires.size &&
                    dependencies.indices.all { i -> can[dependencies[i]].orEmpty().any { it.path == file.requires[i] } }
            }
            if (left.size == files.size) continue
            if (left.isEmpty()) can.remove(id) else can[id] = left
            open += users[id].orEmpty()
        }
        val sure = can.filterValues { it.size == 1 }.mapValues { it.value.single() }
        return sure.filter { (id, file) ->
            !file.isSmall || file.requires.any { byPath[it]?.isSmall == false } || users[id].orEmpty().any { sure[it]?.isSmall == false }
        }
    }

    // ---- names -----------------------------------------------------------------------------------------------------

    private fun name(key: HbcKey?): String? = when (key) {
        is HbcKey.Name -> key.text
        is HbcKey.Index -> key.value.toString()
        null -> null
    }

    private fun named(value: HbcModuleValue): HbcLibraryName? {
        val file = files[value.module] ?: return null
        val start = file.names ?: return null
        return HbcLibraryName(file.library, start + value.names.map { name(it)!! })
    }

    /** `default` in a value that is also there without it: the import helper gives one or the other, and here the other. */
    private fun withoutDefault(values: Set<HbcModuleValue>): List<HbcModuleValue> = values.filterNot { value ->
        value.names.indices.any { i -> value.names[i] == DEFAULT && value.copy(names = value.names.filterIndexed { j, _ -> j != i }) in values }
    }

    /** What [value] of [function] is called, if it is one thing of one library or of a JSEncrypt object made in [function]. */
    private fun find(function: Int, value: HbcValue): HbcLibraryName? {
        val path = value as? HbcValue.Path
        val made = (path?.base ?: value) as? HbcValue.Result
        val call = made?.let { modules.body(function).call(it.offset) }
        if (call?.kind == HbcCallKind.CONSTRUCT) {
            val type = find(function, call.callee)?.takeIf { isType(it) } ?: return null
            return type.copy(names = type.names + path?.keys.orEmpty().map { name(it)!! })
        }
        val origin = modules.origin(function, value, used = true) as? HbcOrigin.Known ?: return null
        return withoutDefault(origin.values).map { named(it) ?: return null }.toSet().singleOrNull()
    }

    /** What [callee] of [function] is, if it is one thing of one library and nothing else writes to it. */
    fun name(function: Int, callee: HbcValue): HbcLibraryName? = any(function, callee)?.takeIf { !isChanged(it) }

    /** Like [name], also if it [isChanged]. */
    fun any(function: Int, callee: HbcValue): HbcLibraryName? = if (files.isEmpty() || isOverLimit) null else find(function, callee)

    private fun isType(name: HbcLibraryName) = name.library == JSENCRYPT && name.names == listOf(TYPE)

    /** [names] as they are compared: a method of a prototype is one of the object, and node-forge has two names for some things. */
    private fun plain(library: String, names: List<String?>): List<String?> {
        val left = names.filter { it !in TRANSPARENT }
        if (library != FORGE) return left
        return when {
            left.firstOrNull() == "rsa" -> listOf("pki") + left
            left.firstOrNull() in FORGE_HASHES -> listOf("md") + left
            left.take(2) == listOf("md", "algorithms") -> listOf("md") + left.drop(2)
            else -> left
        }
    }

    /** Whether other code may have replaced what [name] names, or an object on the way to it. */
    fun isChanged(name: HbcLibraryName): Boolean {
        if (null in unknownFiles || name.names.any { it in unknownFiles }) return true
        val uses = uses[name.library] ?: return false
        if (name.names.any { it in uses.unknown }) return true
        val names = plain(name.library, name.names)
        return (0..names.size).any { names.take(it) in uses.written || it < names.size && names.take(it) + null in uses.written }
    }

    /** Whether what [name] names, or an object on the way to it, is given to a function that is not followed. */
    fun isHandedOn(name: HbcLibraryName): Boolean {
        val given = uses[name.library]?.handedOn ?: return false
        val names = plain(name.library, name.names)
        return (0..names.size).any { names.take(it) in given }
    }

    /** The versions of [library] that the files found here are of. */
    fun versions(library: String): Set<String> = versions.getOrPut(library) {
        files.values.filter { it.library == library && it.names != null }.flatMapTo(HashSet()) { it.versions }
    }

    private val versions = HashMap<String, Set<String>>()

    // ---- what other code does ----------------------------------------------------------------------------------------

    private fun uses(library: String) = uses.getOrPut(library) { Uses() }

    /** The libraries of which [module] requires a file. */
    private fun required(module: Int): Set<String> = required.getOrPut(module) {
        val all = modules.dependencies(module).orEmpty()
        modules.charge(1 + all.size)
        all.mapNotNullTo(HashSet()) { files[it]?.takeIf { file -> '/' in file.path }?.library }
    }

    /** Looks at all code outside the libraries. False: it is too much. */
    private fun look(): Boolean {
        for (function in modules.functions()) {
            val writes = modules.body(function).writes
            if (!modules.charge(writes.size)) return false
            for (write in writes) {
                if (write.getter < 0 || write.key == null) continue
                if (members(write.target).all { parts(function, path(it, listOf(write.key))).isNotEmpty() }) getters += write.getter
            }
        }
        for (function in modules.functions()) {
            val owner = modules.owner(function)
            if (owner in files) continue
            val body = modules.body(function)
            val held = modules.held(function)
            if (!modules.charge(1 + body.writes.size + body.calls.size + body.slotWrites.size + held.size)) return false
            body.writes.forEachIndexed { i, write ->
                for (target in members(write.target)) write(function, owner, target, write.key)
                stored(function, i, write)
            }
            body.slotWrites.forEachIndexed { i, write -> stored(function, write, i) }
            val ofCalls = held.filter { it.by == HbcBody.HeldBy.CALL }.groupBy({ it.index }, { it.value })
            for (call in body.calls) call(function, owner, ofCalls[call.offset].orEmpty(), call)
            for (one in held) if (one.by != HbcBody.HeldBy.CALL) held(function, body, one)
        }
        return modules.charge(0)
    }

    private fun write(function: Int, owner: Int?, target: HbcValue, key: HbcKey?) {
        val text = name(key)
        val name = find(function, target)
        if (name != null) return changed(name.library, name.names + text)
        val origin = modules.origin(function, target, used = true) as? HbcOrigin.Known
        if (origin != null) {
            for (value in origin.values) {
                val part = named(value)
                if (part != null) {
                    changed(part.library, part.names + text)
                } else if (value.module != owner && (value.module in files || required(value.module).isNotEmpty())) {
                    // A module we do not know that requires a library may be a part of it, from another version.
                    unknownFiles += text
                }
            }
            return
        }
        // An object, function or prototype made here is none of a library.
        val isOwn = target is HbcValue.Made || target is HbcValue.Closure ||
            target is HbcValue.Path && target.base is HbcValue.Closure && target.keys == listOf(PROTOTYPE)
        // A key that is not known is almost always written to an object of the app: it is not counted.
        if (isOwn || text == null || owner == null) return
        // A changed file of the library gets its main object as a parameter: `C.AES = ...`.
        for (library in required(owner)) uses(library).unknown += text
    }

    private fun changed(library: String, names: List<String?>) {
        val written = uses(library).written
        val plain = plain(library, names)
        written += plain
        // What the library itself uses by these names.
        when (library) {
            CRYPTO_JS -> if (plain.firstOrNull() in CRYPTO_JS_INSIDE && !isExtension(plain)) written += emptyList<String?>()
            FORGE -> if (plain.firstOrNull() in FORGE_CIPHERS && plain !in FORGE_CIPHER_CALLS) written += listOf<String?>("cipher")
        }
    }

    /** `lib.WordArray.random`, which apps replace, or a new method there. */
    private fun isExtension(names: List<String?>) =
        names.size == 3 && names[0] == "lib" && names[1] == "WordArray" && names[2] != null && names[2] !in WORD_ARRAY

    private fun call(function: Int, owner: Int?, held: List<HbcValue>, call: HbcBody.Call) {
        if (modules.isImportHelper(function, call.offset)) return
        val place = Place(function, HbcBody.HeldBy.CALL, call.offset)
        val path = call.callee as? HbcValue.Path
        val last = name(path?.keys?.lastOrNull())
        val changes = path?.base == HbcValue.Global && path.keys.map { name(it) } in CHANGING
        if (changes && call.argument != null) for (target in members(call.argument)) write(function, owner, target, null)
        val callee = callee(function, place, call)
        // `forge.cipher.registerAlgorithm('AES-CBC', own)`, `C.lib.Cipher.cfg.mixIn({mode: own})`.
        if (callee != null && (last == "registerAlgorithm" || last == "mixIn")) changed(callee.library, callee.names.dropLast(1) + null)
        if (callee != null) return
        val given = ArrayList<HbcValue>()
        if (!changes && call.argument != null) given += members(call.argument)
        given += call.others
        given += held
        var isFollowed: Boolean? = null
        for (one in given.toSet()) for (name in reachable(function, one)) {
            // `sealed.toString(CryptoJS.enc.Utf8)` only reads.
            if (last == "toString" && name.names.firstOrNull() == "enc") continue
            if (isFollowed == null) isFollowed = modules.isFollowed(function, call.callee)
            if (isFollowed) return
            handOn(name, place)
        }
    }

    /** What [call] calls, if it is one thing of one library. Several of one or more libraries are counted. */
    private fun callee(function: Int, place: Place, call: HbcBody.Call): HbcLibraryName? {
        val base = (call.callee as? HbcValue.Path)?.base as? HbcValue.Result
        val isOfNew = base != null && modules.body(function).call(base.offset)?.kind == HbcCallKind.CONSTRUCT
        val parts = if (isOfNew) emptySet() else members(call.callee).flatMapTo(LinkedHashSet()) { parts(function, it) }
        if (!isOfNew && parts.isEmpty()) return null
        val name = find(function, call.callee)
        if (name == null) {
            parts.filterNot { isHarmless(it) }.forEach { lose(it.library, place) }
            return null
        }
        modules.charge(COST)
        calls[place] = HbcLibraryCall(name, call.kind)
        if (call.kind == HbcCallKind.CONSTRUCT && isType(name) && leaves(function, call.offset)) lose(JSENCRYPT, place)
        if (isOfNew && !isHarmless(name)) usedObjects += Place(function, HbcBody.HeldBy.CALL, base.offset)
        return name
    }

    /** The names of what other code can reach through [value] of [function]. */
    private fun parts(function: Int, value: HbcValue): Set<HbcLibraryName> {
        if (value !is HbcValue.Result && value !is HbcValue.Slot && value !is HbcValue.Path) return emptySet()
        return withoutDefault(modules.reached(function, value)).mapNotNullTo(LinkedHashSet()) { named(it) }
    }

    /** [parts], and those that a module of the app exports, if [value] is all it exports. */
    private fun reachable(function: Int, value: HbcValue): Set<HbcLibraryName> {
        if (value !is HbcValue.Result && value !is HbcValue.Slot && value !is HbcValue.Path) return emptySet()
        val values = modules.reached(function, value)
        val exported = values.filter { it.names.isEmpty() && it.module !in files }.flatMap { exported(it.module) }
        // Each question about a module gets all of its exports again.
        modules.charge(exported.size)
        return withoutDefault(values).mapNotNullTo(LinkedHashSet()) { named(it) } + exported
    }

    private fun exported(module: Int): Set<HbcLibraryName> = exports.getOrPut(module) {
        val keys = modules.exportKeys(module)
        modules.charge(1 + keys.size)
        keys.flatMapTo(LinkedHashSet()) { key -> withoutDefault(modules.exported(module, key)).mapNotNull { named(it) } }
    }

    /** [target] gets a part of a library as [keys]: whether reading it there gives that part to [HbcModules] too. */
    private fun isFollowed(function: Int, target: HbcValue, keys: List<HbcKey>, part: Set<HbcLibraryName>): Boolean =
        parts(function, path(target, keys)).containsAll(part)

    private fun path(target: HbcValue, keys: List<HbcKey>) =
        if (target is HbcValue.Path) HbcValue.Path(target.base, target.keys + keys) else HbcValue.Path(target, keys)

    /** What is written to a property. Only an export of a module or a global that is written once is followed. */
    private fun stored(function: Int, index: Int, write: HbcBody.Write) {
        if (isOfImport(function, write)) return
        for (value in members(write.value)) {
            val part = parts(function, value)
            if (part.isEmpty() || write.key != null && members(write.target).all { isFollowed(function, it, listOf(write.key), part) }) continue
            part.forEach { handOn(it, Place(function, HbcBody.HeldBy.WRITE, index)) }
        }
    }

    /** `import * as C` fills its new object `{default: C}`: that is followed. */
    private fun isOfImport(function: Int, write: HbcBody.Write): Boolean =
        members(write.target).all { it is HbcValue.Made && modules.isImportHelper(function, it.offset) }

    private fun stored(function: Int, write: HbcBody.SlotWrite, index: Int) {
        for (value in members(write.value)) {
            val part = parts(function, value)
            if (part.isEmpty() || write.scope != null && parts(function, HbcValue.Slot(write.scope, write.slot)).containsAll(part)) continue
            // Another place than that of what is in an object.
            part.forEach { handOn(it, Place(function, HbcBody.HeldBy.VARIABLE, -1 - index)) }
        }
    }

    /** What is returned, and what is in an object that is written, kept in a variable or returned. */
    private fun held(function: Int, body: HbcBody, held: HbcBody.Held) {
        // The helper of `import * as` copies by name.
        if (held.by == HbcBody.HeldBy.LOST && modules.isImportHelper(function, held.index)) return
        val part = reachable(function, held.value)
        if (part.isEmpty() || held.by == HbcBody.HeldBy.RETURN && function in getters) return
        if (held.by == HbcBody.HeldBy.WRITE && held.field != null) {
            val write = body.writes[held.index]
            if (isOfImport(function, write)) return
            if (write.key != null && members(write.target).all { isFollowed(function, it, listOf(write.key, held.field), part) }) return
        }
        if (held.by == HbcBody.HeldBy.VARIABLE && held.field != null) {
            // `{default: C}`, which `import * as C` makes, is followed.
            val write = body.slotWrites[held.index]
            if (write.scope != null && isFollowed(function, HbcValue.Slot(write.scope, write.slot), listOf(held.field), part)) return
        }
        part.forEach { handOn(it, Place(function, held.by, held.index)) }
    }

    private fun handOn(name: HbcLibraryName, place: Place) {
        val plain = plain(name.library, name.names)
        val handedOn = uses(name.library).handedOn
        handedOn += plain.map { it!! }
        // What the library itself uses by these names, as in [changed].
        when (name.library) {
            CRYPTO_JS -> if (plain.firstOrNull() in CRYPTO_JS_INSIDE && plain.size <= 2) handedOn += emptyList<String>()
            FORGE -> if (plain.firstOrNull() in FORGE_CIPHERS) handedOn += listOf("cipher")
        }
        lose(name.library, place)
    }

    private fun lose(library: String, place: Place) {
        if (lost.getOrPut(library) { HashSet() }.add(place)) modules.charge(COST)
    }

    private fun members(value: HbcValue): Collection<HbcValue> = if (value is HbcValue.OneOf) value.values else listOf(value)

    /** Whether what the call at [offset] gives is put into a variable or object, given to a call, or returned. */
    fun leaves(function: Int, offset: Int): Boolean = offset in made.getOrPut(function) {
        val body = modules.body(function)
        val held = modules.held(function)
        val found = HashSet<Int>()
        modules.charge(body.slotWrites.size + body.writes.size + body.calls.size + held.size)
        fun add(value: HbcValue?) {
            for (one in members(value ?: return)) {
                val base = if (one is HbcValue.Path) one.base else one
                if (base is HbcValue.Result) found += base.offset
            }
        }
        body.slotWrites.forEach { add(it.value) }
        body.writes.forEach { add(it.value) }
        body.calls.forEach { call ->
            add(call.argument)
            call.others.forEach(::add)
        }
        held.forEach { add(it.value) }
        found
    }

    // ---- copies that are not known -----------------------------------------------------------------------------------

    /**
     * Those of [libraries] that are in the file, but not as a file we know. They are given with groups of strings: all of one
     * are in the file only with the library ([dev.cbomatic.api.JsMarker.strings]).
     */
    fun unknownCopies(file: HbcFile, libraries: Map<String, List<List<String>>>): Set<String> {
        val wanted = libraries.values.flatten().flatten().toSet()
        val texts = HashMap<Int, String>()
        val lengths = wanted.mapTo(HashSet()) { it.length }
        for (string in file.strings) if (string.length in lengths) string.text().takeIf { it in wanted }?.let { texts[string.index] = it }
        val all = texts.values.toSet()
        val inFile = libraries.filterValues { groups -> groups.any { all.containsAll(it) } }
        val found = inFile.keys.filterTo(java.util.TreeSet()) { library -> files.values.none { it.library == library && it.names != null } }
        if (found.size == inFile.size) return found
        for (module in modules.modules) {
            if (module in files) continue
            val here = modules.strings(module).mapNotNullTo(HashSet()) { texts[it] }
            for ((library, groups) in inFile) {
                // A module that uses the library names some of its strings too.
                if (library !in found && groups.any { here.containsAll(it) } && library !in required(module)) found += library
            }
        }
        return found
    }

    private companion object {
        /** The steps that something costs which is kept. */
        const val COST = 50
        val FORMS = setOf("enc", "format")
        val DATA = setOf("WordArray", "Base", "CipherParams")
        val SETTERS = setOf("setKey", "setPublicKey", "setPrivateKey")
        const val CRYPTO_JS = "crypto-js"
        const val JSENCRYPT = "jsencrypt"
        const val FORGE = "node-forge"
        const val TYPE = "JSEncrypt"
        val DEFAULT = HbcKey.Name("default", -1)
        val PROTOTYPE = HbcKey.Name("prototype", -1)
        val TRANSPARENT = setOf("default", "prototype", "__proto__", "constructor")

        /** They change their first argument. */
        val CHANGING = setOf(
            listOf("Object", "assign"), listOf("Object", "defineProperties"), listOf("Object", "setPrototypeOf"),
            listOf("Reflect", "set"), listOf("Reflect", "defineProperty"), listOf("Reflect", "setPrototypeOf"),
        )
        val CRYPTO_JS_INSIDE = setOf("algo", "lib", "kdf")

        /** The methods of `lib.WordArray` that crypto-js uses itself, without `random`. */
        val WORD_ARRAY = setOf("init", "create", "extend", "concat", "clamp", "clone", "toString", "mixIn")
        val FORGE_HASHES = setOf("md5", "sha1", "sha256", "sha384", "sha512")
        val FORGE_CIPHERS = setOf("aes", "des", "cipher")
        val FORGE_CIPHER_CALLS = setOf(listOf("cipher", "createCipher"), listOf("cipher", "createDecipher"))
    }
}

/**
 * A file of a library as the compilers of each bytecode version write it.
 *
 * [names] is what it exports, seen from the main object of the library; null if that has no name there. [isSmall]: its code
 * alone does not tell it from others. [versions]: those of the library in which this file and all that it requires are the
 * same; [path] starts with the first of them.
 */
internal class HbcLibraryFile(
    val path: String,
    val names: List<String>?,
    val isSmall: Boolean,
    val requires: List<String>,
    val prints: Map<Int, Long>,
    val versions: List<String> = emptyList(),
) {
    val library: String = path.substringBefore('/').replace(VERSION, "")

    companion object {
        /** What Metro built the libraries with for `library-files.txt`, for a message. */
        const val PRESET = "React Native 0.76.9 preset"

        /** `jsencrypt-3.2.1/`. */
        private val VERSION = Regex("-\\d.*")

        val bundled: List<HbcLibraryFile> by lazy {
            read(checkNotNull(HbcLibraryFile::class.java.getResource("/cbomatic/hermes/library-files.txt")).readText())
        }

        /** The versions of [library] that we know, for a message. */
        fun versions(library: String): String = bundled.filter { it.library == library }.flatMap { it.versions }.distinct()
            .sortedWith(compareBy({ part(it, 0) }, { part(it, 1) }, { part(it, 2) })).joinToString(", ")

        private fun part(version: String, i: Int): Int = version.split('.')[i].toInt()

        /** `path | versions | names, "." for the main object, "-" for none | small or large | required files | version:print ...` */
        fun read(text: String): List<HbcLibraryFile> = text.lineSequence().filter { it.isNotEmpty() && !it.startsWith("#") }.map { line ->
            val fields = line.split('|').map { it.trim() }
            val (path, versions, names, size, requires) = fields
            HbcLibraryFile(
                path,
                when (names) {
                    "-" -> null
                    "." -> emptyList()
                    else -> names.split('.')
                },
                size == "small",
                requires.split(' ').filter { it.isNotEmpty() },
                fields[5].split(' ').associate { it.substringBefore(':').toInt() to it.substringAfter(':').toULong(16).toLong() },
                versions.split(' ').filter { it.isNotEmpty() },
            )
        }.toList()
    }
}

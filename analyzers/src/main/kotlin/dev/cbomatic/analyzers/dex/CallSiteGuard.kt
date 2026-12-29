package dev.cbomatic.analyzers.dex

import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.dexbacked.reference.DexBackedCallSiteReference
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodProtoReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.Reference
import com.android.tools.smali.dexlib2.iface.value.EncodedValue
import com.android.tools.smali.dexlib2.iface.value.EnumEncodedValue
import com.android.tools.smali.dexlib2.iface.value.FieldEncodedValue
import com.android.tools.smali.dexlib2.iface.value.MethodEncodedValue
import com.android.tools.smali.dexlib2.iface.value.MethodHandleEncodedValue
import com.android.tools.smali.dexlib2.iface.value.MethodTypeEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.android.tools.smali.dexlib2.iface.value.TypeEncodedValue

/**
 * Bounds a call site before dexlib2 reads it. A getter of dexlib2 builds the whole item list, nested values included,
 * before the caller can see its size, and does so again for every instruction that names the site: millions of one-byte
 * items would use up the time limit. [check] reads the raw encoded array itself and must be called before any getter.
 * The answer is kept per call site, so many instructions that name one site cost one read. One instance per thread.
 */
internal class CallSiteGuard {
    private val answers = HashMap<Pair<DexBackedDexFile, Int>, Boolean>()

    private val readable = HashMap<Pair<DexBackedDexFile, Int>, Boolean>()

    /**
     * [check], then reads everything the site names, once per site: dexlib2 reads a string or a method only when asked,
     * so a damaged index shows only then. Throws for a damaged site.
     */
    fun readAll(site: CallSiteReference) {
        check(site)
        if (site !is DexBackedCallSiteReference) return
        require(readable.getOrPut(site.dexFile to site.callSiteIndex) { everythingReads(site) }) { "call site" }
    }

    private fun everythingReads(site: CallSiteReference): Boolean = try {
        site.methodName
        read(site.methodProto)
        read(site.methodHandle.memberReference)
        site.extraArguments.forEach(::read)
        true
    } catch (e: RuntimeException) {
        false
    }

    private fun read(v: EncodedValue) {
        when (v) {
            is StringEncodedValue -> v.value
            is TypeEncodedValue -> v.value
            is MethodTypeEncodedValue -> read(v.value)
            is MethodHandleEncodedValue -> read(v.value.memberReference)
            is MethodEncodedValue -> read(v.value)
            is FieldEncodedValue -> read(v.value)
            is EnumEncodedValue -> read(v.value)
        }
    }

    private fun read(r: Reference) {
        when (r) {
            is MethodReference -> {
                r.definingClass
                r.name
                for (p in r.parameterTypes) require(p.toString().isNotEmpty())
                r.returnType
            }
            is FieldReference -> {
                r.definingClass
                r.name
                r.type
            }
            is MethodProtoReference -> {
                for (p in r.parameterTypes) require(p.toString().isNotEmpty())
                r.returnType
            }
        }
    }

    /** Throws [IllegalArgumentException] for a call site that is too large, nested or not inside the file. */
    fun check(site: CallSiteReference) {
        if (site !is DexBackedCallSiteReference) return
        require(answers.getOrPut(site.dexFile to site.callSiteIndex) { bounded(site) }) { "call site" }
    }

    private fun bounded(site: DexBackedCallSiteReference): Boolean = try {
        val data = site.dexFile.dataBuffer
        var at = site.dexFile.buffer.readSmallUint(site.callSiteIdOffset)
        // The item count, ULEB128.
        var count = 0L
        var shift = 0
        do {
            val b = data.readUbyte(at++)
            count = count or ((b and 0x7f).toLong() shl shift)
            shift += 7
        } while (b and 0x80 != 0 && shift < ULEB_BITS)
        var ok = count <= MAX_ITEMS
        var i = 0
        while (ok && i++ < count) {
            val header = data.readUbyte(at++)
            val size = size(header and TYPE_MASK, header ushr TYPE_BITS)
            ok = size != null
            if (size != null && size > 0) {
                at += size
                data.readUbyte(at - 1) // the value ends inside the file
            }
        }
        ok
    } catch (e: RuntimeException) {
        false
    }

    /** Bytes after the header of an `encoded_value`; null for an array, an annotation and an unknown type. */
    private fun size(type: Int, arg: Int): Int? = when (type) {
        NULL, BOOLEAN -> 0
        in SIZED -> arg + 1
        else -> null
    }

    private companion object {
        /** The JVM allows 251 static arguments (JVMS §4.7.23), plus the three items every site has; a little room on top. */
        const val MAX_ITEMS = 260
        const val ULEB_BITS = 35
        const val TYPE_MASK = 0x1f
        const val TYPE_BITS = 5
        const val NULL = 0x1e
        const val BOOLEAN = 0x1f

        /** Numbers (byte to double) and indexes (method type to enum): `value_arg + 1` bytes. */
        val SIZED = setOf(0x00, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b)
    }
}

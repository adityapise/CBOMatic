package dev.cbomatic.tools.bench

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction12x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21s
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22b
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction23x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.time.LocalDateTime
import java.util.HexFormat
import java.util.Random
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * The synthetic NFR-4 reference APK (DESIGN NFR-4, A.18, Appendix I #12): a binary manifest, a multidex set of DEX files
 * from generated classes whose methods call JCA factories (`Cipher`, `MessageDigest`, `KeyPairGenerator`, …) between
 * blocks of arithmetic and branches, and 100 MiB of assets that start with a real media/data magic (so they are not
 * "high-entropy assets") followed by pseudo-random bytes.
 *
 * Deterministic on every OS and JDK: fixed seeds for [java.util.Random] (its algorithm is part of the Java spec), every
 * entry STORED (no zlib output, which differs between zlib builds), one fixed DOS time, entries in a fixed order.
 * Unsigned: the scan reports the missing signature like for any unsigned APK, which costs no measurable time.
 */
public object SynthApk {
    /** Size knobs; [REFERENCE] is the NFR-4 input, tests use a tiny one. */
    public data class Spec(
        val dexFiles: Int,
        val classesPerDex: Int,
        val methodsPerClass: Int,
        /** Arithmetic-and-branch blocks per method (11 code units each). */
        val blocksPerMethod: Int,
        /** Asset sizes in bytes, in entry order. */
        val assetSizes: List<Int>,
    )

    private const val MIB = 1 shl 20

    /** About 150 MB: 10 DEX files of ~4.5 MB and 100 MiB of assets (sizes 1..6 MiB). */
    public val REFERENCE: Spec = Spec(
        dexFiles = 10,
        classesPerDex = 155,
        methodsPerClass = 100,
        blocksPerMethod = 10,
        assetSizes = List(6) { listOf(1, 2, 3, 4, 6) }.flatten().plus(4).map { it * MIB },
    )

    public const val PACKAGE: String = "dev.cbomatic.synth"
    private const val ACTIVITY = "$PACKAGE.MainActivity"
    private const val SEED = 0x5EED_0150L
    private val ZIP_TIME: LocalDateTime = LocalDateTime.of(1981, 1, 1, 1, 1, 2)
    private const val ANDROID_NAME = 0x01010003
    private const val REGISTERS = 6

    /** `synthApk <output.apk> <reference.lock>`: writes the APK, prints its SHA-256 and checks it against the lock. */
    @JvmStatic
    public fun main(args: Array<String>) {
        require(args.size == 2) { "usage: synthApk <output.apk> <reference.lock>" }
        val out = Paths.get(args[0])
        out.parent?.let { Files.createDirectories(it) }
        val part = out.resolveSibling(out.fileName.toString() + ".part")
        Files.newOutputStream(part).use { write(REFERENCE, it) }
        Files.move(part, out, StandardCopyOption.REPLACE_EXISTING)
        val sha = sha256(out)
        val size = Files.size(out)
        println("$sha  $size  bench/${out.fileName}")
        val lock = Paths.get(args[1])
        val locked = if (Files.isRegularFile(lock)) ReferenceLock.parse(Files.readString(lock)).firstOrNull { it.path == "bench/${out.fileName}" } else null
        when {
            locked == null -> println("bench/reference.lock has no line for bench/${out.fileName}; add the line above")
            locked.sha256 != sha || locked.size != size ->
                error("bench/${out.fileName} differs from bench/reference.lock (${locked.sha256}); the generator changed: update the lock")
            else -> println("matches bench/reference.lock")
        }
    }

    /** Writes the APK of [spec] to [out] (not closed). */
    public fun write(spec: Spec, out: OutputStream) {
        val zip = ZipOutputStream(NonClosing(out))
        zip.setLevel(0)
        stored(zip, "AndroidManifest.xml", manifest())
        for (d in 0 until spec.dexFiles) stored(zip, if (d == 0) "classes.dex" else "classes${d + 1}.dex", dex(spec, d))
        spec.assetSizes.forEachIndexed { i, size ->
            val magic = MAGICS[i % MAGICS.size]
            stored(zip, "assets/synth/media_%02d.%s".format(i, magic.extension), asset(magic.bytes, size, SEED + i))
        }
        zip.finish()
    }

    private fun stored(zip: ZipOutputStream, name: String, data: ByteArray) {
        val e = ZipEntry(name)
        e.method = ZipEntry.STORED
        e.size = data.size.toLong()
        e.compressedSize = data.size.toLong()
        e.crc = CRC32().apply { update(data) }.value
        e.setTimeLocal(ZIP_TIME)
        zip.putNextEntry(e)
        zip.write(data)
        zip.closeEntry()
    }

    private fun manifest(): ByteArray {
        val m = AndroidManifestBlock()
        m.packageName = PACKAGE
        m.setVersionCode(1)
        m.versionName = "1.0"
        m.setMinSdkVersion(24)
        m.setTargetSdkVersion(35)
        val app = m.orCreateApplicationElement
        val activity = app.newElement("activity")
        activity.getOrCreateAndroidAttribute("name", ANDROID_NAME).setValueAsString(ACTIVITY)
        val filter = activity.newElement("intent-filter")
        filter.newElement("action").getOrCreateAndroidAttribute("name", ANDROID_NAME).setValueAsString("android.intent.action.MAIN")
        filter.newElement("category").getOrCreateAndroidAttribute("name", ANDROID_NAME).setValueAsString("android.intent.category.LAUNCHER")
        m.refreshFull()
        return m.bytes
    }

    /** One DEX file: [Spec.classesPerDex] classes of [Spec.methodsPerClass] static methods; the first file also holds the activity. */
    internal fun dex(spec: Spec, index: Int): ByteArray {
        val pool = DexPool(Opcodes.forApi(26))
        if (index == 0) {
            pool.internClass(
                ImmutableClassDef(
                    "L${ACTIVITY.replace('.', '/')};", AccessFlags.PUBLIC.value, "Landroid/app/Activity;",
                    null, null, null, null, null, null, null,
                ),
            )
        }
        for (c in 0 until spec.classesPerDex) pool.internClass(generatedClass(spec, index, c))
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data
    }

    private fun generatedClass(spec: Spec, dex: Int, cls: Int): ClassDef {
        val type = "L${PACKAGE.replace('.', '/')}/d$dex/C%04d;".format(cls)
        val methods = (0 until spec.methodsPerClass).map { m ->
            val n = (dex * spec.classesPerDex + cls) * spec.methodsPerClass + m
            ImmutableMethod(
                type, "m%04d".format(m), null, "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                ImmutableMethodImplementation(REGISTERS, body(spec.blocksPerMethod, n, "synth/d$dex/c$cls/m$m"), null, null),
            )
        }
        return ImmutableClassDef(type, AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null, null, methods, null)
    }

    /** Arithmetic blocks with a forward branch each, one JCA call chosen by [n], a unique string, `return-void`. */
    private fun body(blocks: Int, n: Int, marker: String): List<Instruction> = buildList {
        for (b in 0 until blocks) {
            add(ImmutableInstruction21s(Opcode.CONST_16, 2, (n + b) and 0x7fff))
            add(ImmutableInstruction22b(Opcode.ADD_INT_LIT8, 3, 2, 7))
            add(ImmutableInstruction23x(Opcode.MUL_INT, 4, 3, 2))
            add(ImmutableInstruction12x(Opcode.XOR_INT_2ADDR, 4, 3))
            add(ImmutableInstruction21t(Opcode.IF_EQZ, 4, 4)) // over the next const/16 (2 + 2 code units)
            add(ImmutableInstruction21s(Opcode.CONST_16, 5, 1))
        }
        val call = CALLS[n % CALLS.size]
        add(ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(call.algorithm)))
        add(ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, factory(call.owner)))
        add(ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1))
        call.initBits?.let { bits ->
            add(ImmutableInstruction21s(Opcode.CONST_16, 2, bits))
            add(ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, ImmutableMethodReference(call.owner, call.initName, listOf("I"), "V")))
        }
        add(ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(marker)))
        add(ImmutableInstruction10x(Opcode.RETURN_VOID))
    }

    private fun factory(owner: String) = ImmutableMethodReference(owner, "getInstance", listOf("Ljava/lang/String;"), owner)

    private class Call(val owner: String, val algorithm: String, val initName: String = "init", val initBits: Int? = null)

    private val CALLS = listOf(
        Call("Ljavax/crypto/Cipher;", "AES/ECB/PKCS5Padding"),
        Call("Ljava/security/MessageDigest;", "SHA-1"),
        Call("Ljava/security/KeyPairGenerator;", "RSA", "initialize", 2048),
        Call("Ljavax/crypto/Mac;", "HmacSHA256"),
        Call("Ljava/security/Signature;", "SHA256withECDSA"),
        Call("Ljavax/crypto/KeyGenerator;", "AES", "init", 128),
        Call("Ljavax/crypto/Cipher;", "DESede/CBC/PKCS5Padding"),
        Call("Ljava/security/MessageDigest;", "MD5"),
        Call("Ljavax/crypto/Cipher;", "AES/GCM/NoPadding"),
        Call("Ljava/security/KeyPairGenerator;", "EC", "initialize", 256),
    )

    private class Magic(val extension: String, val bytes: ByteArray)

    private fun ascii(s: String) = s.toByteArray(Charsets.US_ASCII)

    private fun bytes(vararg v: Int) = ByteArray(v.size) { v[it].toByte() }

    /** Magics of the A.15 media/data list, so the assets look like ordinary media to the coverage check. */
    private val MAGICS = listOf(
        Magic("png", bytes(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)),
        Magic("jpg", bytes(0xFF, 0xD8, 0xFF, 0xE0)),
        Magic("ogg", ascii("OggS")),
        Magic("webp", ascii("RIFF") + bytes(0, 0, 0, 0) + ascii("WEBP")),
        Magic("mp4", bytes(0, 0, 0, 0x20) + ascii("ftypisom")),
        Magic("tflite", bytes(0x1C, 0, 0, 0) + ascii("TFL3")),
        Magic("db", ascii("SQLite format 3") + bytes(0)),
        Magic("pdf", ascii("%PDF-1.7\n")),
    )

    internal fun asset(magic: ByteArray, size: Int, seed: Long): ByteArray {
        val b = ByteArray(size)
        Random(seed).nextBytes(b)
        magic.copyInto(b)
        return b
    }

    public fun sha256(file: Path): String {
        val md = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(file).use { input ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return HexFormat.of().formatHex(md.digest())
    }

    /** Lets [ZipOutputStream.finish] run without closing the caller's stream. */
    private class NonClosing(private val out: OutputStream) : OutputStream() {
        override fun write(b: Int) = out.write(b)

        override fun write(b: ByteArray, off: Int, len: Int) = out.write(b, off, len)

        override fun flush() = out.flush()

        override fun close() = out.flush()
    }
}

/** One line of `bench/reference.lock`: `<sha256>  <bytes>  <path>`; `bench/…` is in the repo, `corpus/…` in the corpus cache. */
public data class ReferenceLock(val sha256: String, val size: Long, val path: String) {
    public companion object {
        public fun parse(text: String): List<ReferenceLock> = text.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }.map { line ->
            val parts = line.split(Regex("\\s+"))
            require(parts.size == 3 && parts[0].matches(Regex("[0-9a-f]{64}"))) { "bad reference.lock line: $line" }
            ReferenceLock(parts[0], parts[1].toLong(), parts[2])
        }
    }
}

package dev.cbomatic.analyzers.jvm

import com.android.tools.r8.D8
import dev.cbomatic.analyzers.dex.DexIndexer
import dev.cbomatic.analyzers.dex.sinks.Attribution
import dev.cbomatic.analyzers.dex.sinks.SinkRules
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.fixtures.android.FakeContext
import java.util.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JvmToDexTest {
    private val d8 = JvmToDex(minApi = 28, maxRetries = 3)

    private val login = """
        package com.bank;
        import javax.crypto.Cipher;
        public class Login {
            public Object make() throws Exception {
                Runnable r = () -> System.out.println("x");
                return Cipher.getInstance("DES/CBC/PKCS5Padding");
            }
        }
    """
    private val hash = """
        package com.bank;
        public class Hash {
            public Object make() throws Exception { return java.security.MessageDigest.getInstance("MD5"); }
        }
    """
    private val compiled by lazy { Javac.compile(mapOf("com/bank/Login" to login, "com/bank/Hash" to hash)) }
    private val loginClass by lazy { compiled.getValue("com/bank/Login.class") }
    private val hashClass by lazy { compiled.getValue("com/bank/Hash.class") }

    private fun file(name: String, bytes: ByteArray, container: String = "") = ClassFile(container, name, bytes)

    private fun good() = listOf(file("com/bank/Login.class", loginClass), file("com/bank/Hash.class", hashClass))

    private fun algorithms(result: JvmDex): List<Pair<String?, String>> = result.jars.flatMap { it.dex }.flatMap { dex ->
        val index = DexIndexer.build(dex.bytes, dex.name)
        SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(index)).findings(index.callSites)
    }.filterIsInstance<AlgorithmUse>().map { (it.componentHint as? OwnerHint.CodePackage)?.name to (it.rawAlgorithm as ArgValue.Const).v }.sortedBy { it.first }

    /** A whole class file of a Java version D8 does not know. */
    private fun tooNew(bytes: ByteArray): ByteArray = bytes.copyOf().also { it[7] = 70 }

    /** The class with an unknown opcode in place of its first `ldc`, `invokestatic`: the name reads, D8 refuses it. */
    private fun badCode(bytes: ByteArray = hashClass): ByteArray = bytes.copyOf().also { b ->
        val ldc = (0 until b.size - 5).first { b[it] == 0x12.toByte() && b[it + 2] == 0xB8.toByte() }
        b[ldc + 2] = 0xFE.toByte()
    }

    private fun refusedOnly(bytes: ByteArray, reason: ClassFailure, name: String = "com/bank/Login.class") {
        val given = listOf(file(name, bytes), file("com/bank/Hash.class", hashClass))
        val r = d8.convert(given)
        assertEquals(listOf(FailedClass(ClassRef("", name), reason)), r.failed)
        assertEquals(listOf<Pair<String?, String>>("com.bank.Hash" to "MD5"), algorithms(r))
        assertNull(r.jars.single().problem)
        assertEquals(hashClass.size.toLong(), r.jars.single().analysedBytes)
        assertEquals((hashClass.size + bytes.size).toLong(), r.jars.single().bytes)
        assertAccounted(given, r)
    }

    /** Every class is in DEX or failed, never both. */
    private fun assertAccounted(given: List<ClassFile>, r: JvmDex) {
        val seen = r.classes.values + r.failed.map { it.ref }
        assertEquals(given.map { ClassRef(it.container, it.name) }.sortedBy { it.toString() }, seen.sortedBy { it.toString() })
    }

    @Test
    fun `compiled Java gives its algorithm uses`() {
        val r = d8.convert(good())
        assertEquals(listOf<Pair<String?, String>>("com.bank.Hash" to "MD5", "com.bank.Login" to "DES/CBC/PKCS5Padding"), algorithms(r))
        assertEquals(
            mapOf("Lcom/bank/Hash;" to ClassRef("", "com/bank/Hash.class"), "Lcom/bank/Login;" to ClassRef("", "com/bank/Login.class")),
            r.classes,
        )
        assertEquals(emptyList(), r.failed)
        val jar = r.jars.single()
        assertNull(jar.problem)
        assertEquals("classes.dex", jar.dex.single().name)
        assertEquals((loginClass.size + hashClass.size).toLong(), jar.bytes)
        assertEquals(jar.bytes, jar.analysedBytes)
    }

    @Test
    fun `a class that D8 refuses is dropped and the others are converted`() = refusedOnly(badCode(loginClass), ClassFailure.REJECTED)

    /** D8 names one of them per run, so without the version check they would use up the retries and lose the jar. */
    @Test
    fun `classes of a newer Java never reach D8 and cost no retry`() {
        val new = Javac.compile((1..10).associate { "com/bank/N$it" to "package com.bank; class N$it {}" }).map { (name, b) -> file(name, tooNew(b)) }
        val given = new + file("com/bank/Hash.class", hashClass)
        val r = JvmToDex(minApi = 28, maxRetries = 0).convert(given)
        assertNull(r.jars.single().problem)
        assertEquals(List(10) { ClassFailure.TOO_NEW }, r.failed.map { it.reason })
        assertEquals(hashClass.size.toLong(), r.jars.single().analysedBytes)
        assertEquals(listOf<Pair<String?, String>>("com.bank.Hash" to "MD5"), algorithms(r))
        assertAccounted(given, r)
    }

    @Test
    fun `bad byte code is dropped and the other class is converted`() {
        val given = listOf(file("com/bank/Hash.class", badCode()), file("com/bank/Login.class", loginClass))
        val r = d8.convert(given)
        assertEquals(listOf(FailedClass(ClassRef("", "com/bank/Hash.class"), ClassFailure.REJECTED)), r.failed)
        assertEquals(listOf<Pair<String?, String>>("com.bank.Login" to "DES/CBC/PKCS5Padding"), algorithms(r))
    }

    @Test
    fun `a truncated class never reaches D8`() = refusedOnly(loginClass.copyOf(loginClass.size - 40), ClassFailure.NOT_A_CLASS)

    /** D8 allocates what an attribute claims: without the reader's check this is an OutOfMemoryError. */
    @Test
    fun `an attribute claiming 2 GB never reaches D8`() {
        val b = loginClass.copyOf()
        val claim = String(b, Charsets.ISO_8859_1).lastIndexOf("\u0000\u0000\u0000\u0002") // the last SourceFile or NestHost
        java.nio.ByteBuffer.wrap(b).putInt(claim, Int.MAX_VALUE - 8)
        refusedOnly(b, ClassFailure.NOT_A_CLASS)
    }

    /** With one retry too few the rest is halved, so the jar is analysed all the same. */
    @Test
    fun `every refused class costs one retry, then the jar is halved`() {
        val given = listOf(file("com/bank/Login.class", badCode(loginClass)), file("com/bank/Hash.class", badCode()))
        for (retries in 0..2) {
            val r = JvmToDex(minApi = 28, maxRetries = retries).convert(given)
            assertNull(r.jars.single().problem)
            assertEquals(listOf(ClassFailure.REJECTED, ClassFailure.REJECTED), r.failed.map { it.reason })
            assertAccounted(given, r)
        }
    }

    /** An annotation of [depth] nested arrays overflows D8's stack, and D8 names no class. */
    private fun overflow(name: String, depth: Int = 2_000_000): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        java.io.DataOutputStream(out).apply {
            writeInt(0xCAFEBABE.toInt()); writeInt(61); writeShort(7)
            writeByte(1); writeUTF(name); writeByte(7); writeShort(1)
            writeByte(1); writeUTF("java/lang/Object"); writeByte(7); writeShort(3)
            writeByte(1); writeUTF("RuntimeVisibleAnnotations"); writeByte(1); writeUTF("LB;")
            writeShort(0x21); writeShort(2); writeShort(4); writeShort(0); writeShort(0); writeShort(0)
            writeShort(1); writeShort(5); writeInt(8 + depth * 3 + 3)
            writeShort(1); writeShort(6); writeShort(1); writeShort(5)
            repeat(depth) { writeByte('['.code); writeShort(1) }
            writeByte('['.code); writeShort(0)
        }
        return out.toByteArray()
    }

    /** [count] classes `p/C000000`, … of [methods] empty methods each. */
    private fun copies(count: Int, methods: Int): List<ClassFile> {
        val body = (0 until methods).joinToString("\n") { "public void m$it() {}" }
        val one = Javac.compile(mapOf("p/C000000" to "package p; public class C000000 { $body }")).getValue("p/C000000.class")
        val at = String(one, Charsets.ISO_8859_1).indexOf("p/C000000")
        return (0 until count).map { i ->
            val name = "p/C%06d".format(i)
            val bytes = one.copyOf()
            name.toByteArray().copyInto(bytes, at)
            file("$name.class", bytes)
        }
    }

    @Test
    fun `a class that overflows D8 among 200 good ones loses only itself`() {
        // "p/C000099x" sorts into the middle
        val given = copies(200, 1) + file("p/C000099x.class", overflow("p/C000099x")) + file("com/bank/Hash.class", hashClass)
        val r = d8.convert(given)
        assertEquals(listOf(FailedClass(ClassRef("", "p/C000099x.class"), ClassFailure.REJECTED)), r.failed)
        val jar = r.jars.single()
        assertNull(jar.problem)
        assertEquals(jar.bytes - given[200].bytes.size, jar.analysedBytes)
        assertEquals(listOf<Pair<String?, String>>("com.bank.Hash" to "MD5"), algorithms(r))
        assertEquals(List(jar.dex.size) { if (it == 0) "classes.dex" else "classes${it + 1}.dex" }, jar.dex.map { it.name })
        assertAccounted(given, r)
    }

    @Test
    fun `many classes that overflow D8 stop at the run limit in under a minute`() {
        val given = (0 until 40).map { file("B%02d.class".format(it), overflow("B%02d".format(it), 1_000_000)) }
        val start = System.nanoTime()
        val r = d8.convert(given)
        assertTrue(System.nanoTime() - start < 60_000_000_000L)
        assertEquals(JvmToDex.RUNS, r.jars.single().problem)
        assertEquals(setOf(ClassFailure.REJECTED, ClassFailure.JAR_NOT_ANALYSED), r.failed.map { it.reason }.toSet())
        assertAccounted(given, r)
    }

    /** Every retry compiles nearly the whole jar again, so the eighth retry reaches 8 times its bytes. */
    @Test
    fun `the class bytes given to D8 are bounded`() {
        val bad = (0 until 10).map { "com/bank/Z$it" }
        val given = Javac.compile(bad.associateWith { bad(it) }).map { (name, b) -> file(name, badCode(b)) } + copies(50, 40)
        val r = JvmToDex(minApi = 28, maxRetries = 20).convert(given)
        assertEquals(JvmToDex.BYTES, r.jars.single().problem)
        assertEquals(8, r.failed.count { it.reason == ClassFailure.REJECTED })
        assertEquals(52, r.failed.count { it.reason == ClassFailure.JAR_NOT_ANALYSED })
        assertAccounted(given, r)
    }

    private fun bad(name: String) = """
        package ${name.substringBeforeLast('/').replace('/', '.')};
        class ${name.substringAfterLast('/')} {
            Object make() throws Exception { return java.security.MessageDigest.getInstance("MD2"); }
        }
    """

    /** D8 names one of them per run: once the retries are used up, the named class is still dropped. */
    @Test
    fun `20 named bad classes among 200 lose only themselves`() {
        val names = (0 until 20).map { "p/C%06dx".format(it * 10) }
        val bad = Javac.compile(names.associateWith { bad(it) }).map { (name, b) -> file(name, badCode(b)) }
        val given = copies(200, 1) + bad
        val r = JvmToDex(minApi = 28, maxRetries = 1).convert(given)
        assertNull(r.jars.single().problem)
        assertEquals(bad.map { FailedClass(ClassRef("", it.name), ClassFailure.REJECTED) }.sortedBy { it.ref.name }, r.failed)
        assertAccounted(given, r)
    }

    @Test
    fun `a jar at the run limit leaves the other jar whole`() {
        val names = (0 until 100).map { "com/bank/Z$it" }
        val bad = Javac.compile(names.associateWith { bad(it) }).map { (name, b) -> file(name, badCode(b), "classes.jar") }
        val given = bad + file("com/bank/Hash.class", hashClass, "libs/a.jar")
        val r = JvmToDex(minApi = 28, maxRetries = 0).convert(given)
        val (limited, good) = r.jars
        assertEquals("classes.jar" to JvmToDex.RUNS, limited.container to limited.problem)
        assertNull(good.problem)
        assertEquals(hashClass.size.toLong(), good.analysedBytes)
        assertEquals(listOf<Pair<String?, String>>("com.bank.Hash" to "MD5"), algorithms(r))
        assertAccounted(given, r)
    }

    @Test
    fun `out of memory keeps the DEX made before and runs D8 no more`() {
        var runs = 0
        // run 1 fails on the whole jar, run 2 converts the first half, run 3 runs out of memory
        val d8 = JvmToDex(minApi = 28, maxRetries = 0) { command, executor ->
            if (++runs == 3) throw OutOfMemoryError()
            D8.run(command, executor)
        }
        val given = copies(8, 1) + file("p/C000007x.class", badCode(Javac.compile(mapOf("p/C000007x" to bad("p/C000007x"))).values.single()))
        val r = d8.convert(given)
        val jar = r.jars.single()
        assertEquals(3, runs)
        assertEquals(JvmToDex.MEMORY, jar.problem)
        assertEquals(listOf("classes.dex"), jar.dex.map { it.name })
        assertTrue(r.classes.isNotEmpty())
        // run 1 named the bad class; all others without DEX were never converted
        val (rejected, left) = r.failed.partition { it.reason == ClassFailure.REJECTED }
        assertEquals(listOf("p/C000007x.class"), rejected.map { it.ref.name })
        assertTrue(left.isNotEmpty() && left.all { it.reason == ClassFailure.JAR_NOT_ANALYSED })
        assertEquals(given.filter { g -> r.classes.values.any { it.name == g.name } }.sumOf { it.bytes.size.toLong() }, jar.analysedBytes)
        assertAccounted(given, r)
    }

    @Test
    fun `halving gives the same result for any order of the input`() {
        val given = copies(40, 1) + file("p/C000007x.class", overflow("p/C000007x")) + file("com/bank/Hash.class", badCode())
        val a = JvmToDex(minApi = 28, maxRetries = 0).convert(given)
        val b = JvmToDex(minApi = 28, maxRetries = 0).convert(given.shuffled(Random(7)))
        assertTrue(a.jars.single().dex.size > 1)
        assertEquals(a.jars.single().dex.map { it.name }, b.jars.single().dex.map { it.name })
        a.jars.single().dex.zip(b.jars.single().dex).forEach { (x, y) -> assertContentEquals(x.bytes, y.bytes) }
        assertEquals(a.classes, b.classes)
        assertEquals(a.failed, b.failed)
    }

    /** Bad classes sort between the related ones, so that halving parts them. */
    @Test
    fun `nest members, lambdas and default methods split across DEX sets change nothing`() {
        val related = Javac.compile(
            mapOf(
                "com/bank/Impl" to """
                    package com.bank;
                    public class Impl implements Shape {
                        public Object make() throws Exception { return Shape.super.make(); }
                    }
                """,
                "com/bank/Outer" to """
                    package com.bank;
                    public class Outer {
                        private String name = "x";
                        class Inner {
                            Object make() throws Exception { return javax.crypto.Cipher.getInstance("AES/GCM/NoPadding") + name; }
                        }
                        public Object make() throws Exception {
                            java.util.concurrent.Callable<Object> c = () -> javax.crypto.Mac.getInstance("HmacSHA1");
                            Shape s = new Shape() {};
                            return new Inner().make() + "" + c.call() + s.make();
                        }
                    }
                """,
                "com/bank/Shape" to """
                    package com.bank;
                    public interface Shape {
                        default Object make() throws Exception { return java.security.MessageDigest.getInstance("SHA-1"); }
                    }
                """,
            ),
            release = 17,
        ).map { (name, b) -> file(name, b) }
        assertEquals(5, related.size)
        val between = listOf("com/bank/Implx", "com/bank/Outer\$0", "com/bank/Outer\$2", "com/bank/Outerx")
        val bad = Javac.compile(between.associateWith { bad(it) }).map { (name, b) -> file(name, badCode(b)) }
        val whole = d8.convert(related)
        val split = JvmToDex(minApi = 28, maxRetries = 0).convert(related + bad)
        assertNull(split.jars.single().problem)
        assertEquals(bad.map { it.name }.sorted(), split.failed.map { it.ref.name })
        assertTrue(split.jars.single().dex.size > 1)
        assertEquals(whole.classes, split.classes)
        assertTrue(algorithms(whole).map { it.second }.containsAll(listOf("HmacSHA1", "SHA-1")))
        assertEquals(algorithms(whole), algorithms(split))
        // no class, synthetic or not, is in two DEX sets
        val types = split.jars.single().dex.flatMap { DexIndexer.build(it.bytes, it.name).classes.keys }
        assertEquals(split.classes.keys.toList(), types.sorted())
    }

    @Test
    fun `a wrong name, a second copy and an unreadable class are refused`() {
        val given = listOf(
            file("com/bank/Hash.class", hashClass, "classes.jar"),
            file("com/bank/Hash.class", hashClass, "libs/a.jar"),
            file("com/bank/Other.class", loginClass, "libs/a.jar"),
            file("Empty.class", ByteArray(0), "libs/a.jar"),
            file("Cut.class", loginClass.copyOf(30), "libs/a.jar"),
        )
        val r = d8.convert(given)
        assertEquals(mapOf("Lcom/bank/Hash;" to ClassRef("classes.jar", "com/bank/Hash.class")), r.classes)
        assertEquals(
            listOf(
                "Cut.class" to ClassFailure.NOT_A_CLASS,
                "Empty.class" to ClassFailure.NOT_A_CLASS,
                "com/bank/Hash.class" to ClassFailure.DUPLICATE,
                "com/bank/Other.class" to ClassFailure.NAME_MISMATCH,
            ),
            r.failed.map { it.ref.name to it.reason },
        )
        assertEquals(0L, r.jars.last().analysedBytes)
        assertAccounted(given, r)
    }

    @Test
    fun `all classes bad gives no DEX and no exception`() {
        val given = listOf(file("com/bank/Login.class", tooNew(loginClass)), file("com/bank/Hash.class", badCode()))
        val r = d8.convert(given)
        assertTrue(r.jars.single().dex.isEmpty())
        assertEquals(0L, r.jars.single().analysedBytes)
        assertEquals(emptyMap(), r.classes)
        assertEquals(2, r.failed.size)
        assertAccounted(given, r)
    }

    @Test
    fun `nothing to convert`() {
        assertTrue(d8.convert(emptyList()).jars.isEmpty())
    }

    @Test
    fun `Java 21 classes convert`() {
        val source = """
            package com.bank;
            public class Shapes {
                sealed interface Shape permits Square {}
                record Square(int side) implements Shape {}
                String of(Object o) throws Exception {
                    return switch (o) {
                        case Square(int side) when side > 1 -> javax.crypto.Mac.getInstance("HmacSHA1") + "" + side;
                        case String s -> s;
                        default -> "";
                    };
                }
            }
        """
        val classes = Javac.compile(mapOf("com/bank/Shapes" to source), release = 21).map { (name, bytes) -> file(name, bytes) }
        val r = d8.convert(classes)
        assertEquals(emptyList(), r.failed)
        assertEquals(3, r.classes.size)
        assertEquals(listOf<Pair<String?, String>>("com.bank.Shapes" to "HmacSHA1"), algorithms(r))
    }

    /** Java 9 and newer join strings with `invoke-custom`; Java 8 uses `StringBuilder` (A02c). */
    @Test
    fun `joined algorithm names are the same for Java 8 and Java 17`() {
        val source = """
            package com.bank;
            import javax.crypto.Cipher;
            import java.security.MessageDigest;
            public class Names {
                public void make(String unknown) throws Exception {
                    String mode = "CBC";
                    char c = 'C';
                    int bits = 256;
                    long wide = 512L;
                    String aes = "AES/";
                    Cipher.getInstance("AES/" + mode);
                    Cipher.getInstance(aes + mode + "/PKCS5Padding");
                    Cipher.getInstance(aes + c + "BC/NoPadding");
                    MessageDigest.getInstance("SHA-" + bits);
                    MessageDigest.getInstance(wide + "-" + bits + "-" + mode);
                    Cipher.getInstance("\u0001\u0002" + mode);
                    Cipher.getInstance("RSA/" + unknown);
                }
            }
        """
        fun found(release: Int): List<String> = d8.convert(Javac.compile(mapOf("com/bank/Names" to source), release).map { (name, b) -> file(name, b) })
            .jars.single().dex.flatMap { dex ->
                val index = DexIndexer.build(dex.bytes, dex.name)
                SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(index)).findings(index.callSites)
            }.filterIsInstance<AlgorithmUse>().map { it.rawAlgorithm.toString() }.sorted()
        val eight = found(8)
        val expected = listOf("AES/CBC", "AES/CBC/PKCS5Padding", "AES/CBC/NoPadding", "SHA-256", "512-256-CBC", "\u0001\u0002CBC")
        assertEquals((expected.map { ArgValue.Const(it).toString() } + ArgValue.Runtime.toString()).sorted(), eight)
        assertEquals(eight, found(17))
    }

    @Test
    fun `equal classes give equal bytes, in any order`() {
        val a = d8.convert(good())
        val b = d8.convert(good().reversed())
        assertContentEquals(a.jars.single().dex.single().bytes, b.jars.single().dex.single().bytes)
        assertEquals(a.classes, b.classes)
    }

    @Test
    fun `mutated classes never throw and every class is accounted for`() {
        val random = Random(20_261_227)
        repeat(200) {
            val bytes = loginClass.copyOf()
            repeat(1 + random.nextInt(4)) { bytes[8 + random.nextInt(bytes.size - 8)] = random.nextInt(256).toByte() }
            val given = listOf(file("com/bank/Login.class", bytes), file("com/bank/Hash.class", hashClass))
            val r = d8.convert(given)
            assertAccounted(given, r)
        }
    }

    @Test
    fun `thousands of classes go into more than one DEX file`() {
        // 3,000 classes of 25 methods are over the 65,536 method references of one DEX file.
        val classes = copies(3_000, 25)
        val r = d8.convert(classes)
        assertEquals(3_000, r.classes.size)
        assertEquals(listOf("classes.dex", "classes2.dex"), r.jars.single().dex.map { it.name })
    }
}

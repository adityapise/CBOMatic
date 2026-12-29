package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.material.HermesFiles
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The dataflow on what `hermesc` makes of our JavaScript. Every expected value is worked out by hand from the source in
 * `hbc/src`: `?` stands where the function alone cannot tell, or where the reader gives up a value that is there.
 */
class HbcDataflowTest {
    /** One binary: [optimised] is `-O`, else `-O0`. */
    private class Binary(val version: Int, val optimised: Boolean, name: String) {
        val where = "$version/$name${if (optimised) "" else "-O0"}"
        val read = HbcRender(HbcFile.read(HermesFiles.binary(version, if (optimised) name else "$name-O0")))
    }

    private fun each(name: String, versions: List<Int> = HermesFiles.VERSIONS, check: Binary.() -> Unit) {
        for (version in versions) for (optimised in listOf(true, false)) Binary(version, optimised, name).check()
    }

    private fun Binary.calls(function: String, vararg expected: String) =
        assertEquals(expected.toList(), read.calls(function), "$where $function")

    private fun Binary.returns(function: String, vararg expected: String) =
        assertEquals(expected.toList(), read.returns(function), "$where $function")

    @Test
    fun `crypto-js calls have their path, mode, padding and iv`() = each("crypto") {
        val aes = "global.CryptoJS.AES"
        calls(
            "encryptEcb",
            "global.CryptoJS.enc.Utf8.parse(global.CryptoJS.enc.Utf8, 'test-key-not-a-secret-0123456789')",
            "$aes.encrypt($aes, p1, result(global.CryptoJS.enc.Utf8.parse), " +
                "{mode: global.CryptoJS.mode.ECB, padding: global.CryptoJS.pad.Pkcs7})",
        )
        calls("encryptCbc", "$aes.encrypt($aes, p1, p2, {iv: p3, mode: global.CryptoJS.mode.CBC})")
        // The call has no third argument: `this`, data and passphrase.
        calls("encryptDefault", "$aes.encrypt($aes, p1, p2)")
        returns("encryptDefault", "result($aes.encrypt)")
        calls("global", "global.require(undefined, 'crypto-js')")
        assertEquals("global.CryptoJS = result(global.require)", read.writes("global").single { "crypt" !in it && "KEY" !in it }, where)
    }

    @Test
    fun `values from two branches are a set, a parameter stays one`() = each("join") {
        val aes = "global.CryptoJS.AES"
        calls("byBranch", "$aes.encrypt($aes, p2, p3, {mode: <global.CryptoJS.mode.CBC | global.CryptoJS.mode.ECB>})")
        calls("byParameter", "$aes.encrypt($aes, p2, p3, {mode: p1})")
        // Every case of the jump table is reached, each with its own word.
        val words = "zero one two three four five six seven eight nine ten eleven".split(' ')
        assertEquals(words.map { "p2(undefined, '$it')" }.sorted(), read.calls("bySwitch").sorted(), where)
    }

    @Test
    fun `node-forge and jsencrypt calls have their names, sizes and options`() = each("libs") {
        val cipher = "global.forge.cipher"
        val rsa = "global.forge.pki.rsa"
        calls("cipherLiteral", "$cipher.createCipher($cipher, 'AES-CBC', p1)")
        calls("cipherVariable", "$cipher.createCipher($cipher, 'AES-CBC', p1)")
        calls("cipherParameter", "$cipher.createCipher($cipher, p1, p2)")
        calls("rsaNumber", "$rsa.generateKeyPair($rsa, 2048)")
        calls("rsaOptions", "$rsa.generateKeyPair($rsa, {bits: 2048})")
        val encryptor = "new result(global.JSEncrypt)"
        calls(
            "rsaEncrypt",
            "new global.JSEncrypt(?, {default_key_size: 2048})",
            "$encryptor.setPublicKey($encryptor, p1)",
            "$encryptor.encrypt($encryptor, p2)",
        )
        returns("rsaEncrypt", "result($encryptor.encrypt)")
    }

    @Test
    fun `a Metro module calls its parameters, and its functions reach them through slots`() = each("metro") {
        val global = read.facts("global")
        assertEquals(
            listOf(
                "global.__d(undefined, function , 0, [1, 2])",
                "global.__d(undefined, function , 1, {})",
                "global.__d(undefined, function , 2, {})",
            ),
            read.calls(global),
            where,
        )
        val factories = global.filterIsInstance<HbcFact.Call>().map { (it.arguments!![1] as HbcValue.Closure).function }
        val first = read.facts(factories[0])
        assertEquals(listOf("p2(undefined, p7[0])", "p3(undefined, p7[1])"), read.calls(first), where)
        assertEquals(listOf("p6.seal = function "), read.writes(first), where)

        // The compiler gives only the captured variables a slot; without -O the seven parameters come first.
        val library = if (optimised) 0 else 7
        val config = library + 1
        assertTrue("own[$library] = result(p2)" in read.slots(first), where)
        assertTrue("own[$config] = result(p3)" in read.slots(first), where)
        val made = first.filterIsInstance<HbcFact.Scope>().single()
        val seal = first.filterIsInstance<HbcFact.Child>().single()
        assertEquals(HbcScope.Own(made.offset), seal.scope, where)
        assertEquals(
            listOf(
                "up0[$library].AES.encrypt(up0[$library].AES, p1, up0[$config].key, {mode: up0[$library].mode.ECB})",
            ),
            read.calls(read.facts(seal.function)),
            where,
        )
        assertEquals(
            listOf("p5.exports = {AES: {encrypt: function encrypt}, mode: {ECB: 1}}"),
            read.writes(read.facts(factories[1])),
            where,
        )
        assertEquals(listOf("p6.default = {key: 'test-key-not-a-secret'}"), read.writes(read.facts(factories[2])), where)
    }

    @Test
    fun `trap - a variable that a loop changes`() = each("values") { calls("loop", "p2(undefined, <'CBC' | 'ECB'>)") }

    @Test
    fun `trap - a variable that is set in try, read in catch and after it`() = each("values") {
        // g() throws after the first assignment and before the second; nothing else in the block can throw.
        calls("guarded", "p2(undefined)", "p1(undefined, 'SHA1')", "p1(undefined, <'SHA1' | 'SHA256'>)")
    }

    @Test
    fun `trap - an object that a call may have changed`() = each("values") {
        val flags = "[1.5, -7, 100000, true, false, null, undefined]"
        calls("changed", "p1(undefined, {flags: $flags, mode: 'CBC', size: 128})", "p2(undefined, ?)")
    }

    @Test
    fun `trap - a computed key, and nested literals`() = each("values") {
        // Optimised, the numeric keys come from the key buffer, where they are not trusted.
        val numbers = if (optimised) "{...}" else "{2.5: 'two', [1]: 'one'}"
        calls("computed", "p2(undefined, ?, {list: ['RSA', ['EC']], outer: {inner: 'DES'}}, $numbers)")
    }

    @Test
    fun `a switch on strings gives each result once`() = each("values") {
        val all = listOf("'AES'", "'DES'", "'RSA'", "'EC'", "'DH'", "'DSA'", "'MD5'", "'SHA1'", "undefined")
        assertEquals(all.sorted(), read.returns("pick").sorted(), where)
    }

    @Test
    fun `trap - text put together at run time`() = each("values") { calls("concat", "p2(undefined, ?)") }

    @Test
    fun `six arguments keep their order`() = each("values") {
        calls("six", "p1(undefined, 'a', 2, 3.5, null, true, undefined)")
    }

    @Test
    fun `trap - a captured variable that is written twice`() = each("values") {
        calls("captured", "p1(undefined, function read)")
        val facts = read.facts("captured")
        // Without -O the closure is variable 2, after `f` and `v`, and the call could have changed it: only its name is known.
        assertEquals(listOf(if (optimised) "function read" else "own[2]"), read.returns(facts), where)
        val slot = if (optimised) 0 else 1
        val written = read.slots(facts).filter { it.startsWith("own[$slot]") && "undefined" !in it }
        assertEquals(listOf("own[$slot] = 'first'", "own[$slot] = 'second'"), written, where)
        // Which of the two the closure sees is not for this function to say.
        returns("read", "up0[$slot]")
    }

    @Test
    fun `trap - a closure changes a variable that is read later`() = each("traps") {
        // The answer is CBC: only the name of the variable is given, not the 'ECB' that was put there. Without -O `f` lives
        // beside `mode`, with `run` between them, where the closure could have changed it as well.
        calls("byClosure", "p2(undefined, function )", if (optimised) "p1(undefined, own[0])" else "own[0](undefined, own[2])")
    }

    @Test
    fun `trap - a loop keeps the object of the round before`() = each("traps") {
        // The answer is CBC. Only where the new object is made after the old one is read can it be given.
        // Without -O `before` is variable 2, after `n` and `f`: its field has a name, which says nothing of the value.
        val mode = if (!optimised) "own[2].mode" else if (version == 96) "?" else "'CBC'"
        calls("previous", "p2(undefined, $mode)")
    }

    @Test
    fun `trap - a field that only one branch sets`() = each("traps") { calls("oneBranch", "p2(undefined, ?)") }

    @Test
    fun `the handler of a function with a large header is found in 96`() {
        // The compiler of 96 (see hbc/README.md, -O -g0) on: function big(f) { try { f(1); ... } catch (e) { f("CAUGHT"); } }
        // with 9,000 times f(1), then module.exports = big. The body is 45,033 bytes; a small header holds up to 32,767.
        val packed = javaClass.getResourceAsStream("large96.hbc.gz")!!
        val read = HbcRender(HbcFile.read(java.util.zip.GZIPInputStream(packed).use { it.readBytes() }))
        assertEquals(listOf(null, null), read.checked.errors)
        assertEquals(listOf(0, 1), read.checked.handlers.map { it.size })
        assertEquals(List(9000) { "p1(undefined, 1)" } + "p1(undefined, 'CAUGHT')", read.calls("big"))
    }

    @Test
    fun `classes - calls on this, on new objects and to super`() = each("classes", listOf(98, 99)) {
        val cipher = "global.forge.cipher"
        calls("make", "$cipher.createCipher($cipher, this.name, p1)")
        calls("seal", "this.make(this, this.key)")
        calls("Sealed", "new ?(?, 'AES-CBC')")
        assertEquals(listOf("new result(?).key = p1"), read.writes("Sealed"), where)
        assertEquals(listOf("object.name = p1"), read.writes("Box"), where)
        val run = read.calls("run").filterNot { it.startsWith("builtin 44 ") }
        if (optimised) {
            // Box and Sealed are put inline: the objects have a prototype that this function does not know.
            assertEquals(listOf("?({...}, p1)", "new ?(?, 'AES-CBC')", "new result(?).seal(new result(?))"), run, where)
            assertEquals(listOf("object.name = 'AES-ECB'", "new result(?).key = p1"), read.writes("run"), where)
        } else {
            // Slot 0 is Box and slot 1 is Sealed, in the order of the source.
            val box = "new result(up0[0])"
            val sealed = "new result(up0[1])"
            val expected = listOf("new up0[0](?, 'AES-ECB')", "$box.make($box, p1)", "new up0[1](?, p1)", "$sealed.seal($sealed)")
            assertEquals(expected, run, where)
        }
    }

    @Test
    fun `all real files are read within the limits, twice with the same result`() {
        for (version in HermesFiles.VERSIONS) for (name in HermesFiles.small(version) + "long") {
            val file = HbcFile.read(HermesFiles.binary(version, name))
            val (first, second) = List(2) { HbcRender(file).results }
            assertEquals(file.functions.indices.toList(), first.flatMap { it.functions }.sorted(), "$version/$name")
            assertTrue(first.all { it.error == null }, "$version/$name")
            assertEquals(first.map { Triple(it.functions, it.facts, it.steps) }, second.map { Triple(it.functions, it.facts, it.steps) })
        }
    }
}

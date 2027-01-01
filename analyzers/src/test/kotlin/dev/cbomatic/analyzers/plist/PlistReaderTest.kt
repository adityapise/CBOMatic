package dev.cbomatic.analyzers.plist

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class PlistReaderTest {
    private fun resource(name: String) =
        checkNotNull(javaClass.getResourceAsStream("/plist/$name")) { name }.use { it.readBytes() }

    private fun error(bytes: ByteArray, limits: PlistLimits = PlistLimits()): PlistError? {
        val result = Plist.read(bytes, limits)
        if (result.error != null) assertNull(result.root, "never half a result")
        return result.error
    }

    private fun root(bytes: ByteArray): PValue {
        val result = Plist.read(bytes)
        assertNull(result.error)
        return checkNotNull(result.root)
    }

    @Test
    fun `binary and XML of one value give equal results`() {
        for (name in listOf("rich", "many", "livecontainer")) {
            assertEquals(root(resource("$name.xml")), root(resource("$name.bplist")), name)
        }
        val rich = (root(resource("rich.bplist")) as PValue.Dict).entries
        assertEquals("नमस्ते 😀", (rich["utf16"] as PValue.Text).value)
        assertEquals(
            listOf("0", "1", "255", "256", "65535", "65536", "4294967296", "9223372036854775807", "-1",
                "-9223372036854775808", "18446744073709551615"),
            (rich["ints"] as PValue.Items).items.map { (it as PValue.Whole).value.toString() },
        )
        assertEquals(300, (root(resource("many.bplist")) as PValue.Dict).entries.size)
    }

    @Test
    fun `offsets and references of 1 to 8 bytes`() {
        for (size in 1..8) {
            val b = Bplist(size, size)
            b.add(b.array(1, 2))
            b.add(b.text("a"))
            b.add(b.utf16("é"))
            assertEquals(PValue.Items(listOf(PValue.Text("a"), PValue.Text("é"))), root(b.bytes()), "size $size")
        }
    }

    @Test
    fun `a shared object is read once and counted every time`() {
        val b = Bplist()
        b.add(b.array(1, 1, 1))
        b.add(b.text("abcd"))
        val result = Plist.read(b.bytes())
        // Two objects, three references, four characters.
        assertEquals(9, result.steps)
        assertNull(error(b.bytes(), PlistLimits(maxValues = 4)))
        assertEquals(PlistError.TOO_MANY_VALUES, error(b.bytes(), PlistLimits(maxValues = 3)))
        assertNull(error(b.bytes(), PlistLimits(maxSteps = 9)))
        assertEquals(PlistError.BUDGET, error(b.bytes(), PlistLimits(maxSteps = 8)))
    }

    @Test
    fun `every lookup of a dictionary key is charged by its length`() {
        val b = Bplist()
        b.add(b.dict(*Array(1000) { 1 + it % 2 to 3 }))
        b.add(b.text("k".repeat(10_000)))
        b.add(b.text("x"))
        b.add(byteArrayOf(9))
        // Objects 1 and 2 are one text in the file, and two texts once read.
        val bytes = b.bytes { at -> listOf(at[0], at[1], at[1], at[3]) }
        assertEquals(PlistError.BUDGET, error(bytes, PlistLimits(maxSteps = 100_000)))
    }

    @Test
    fun `XML in another declared encoding is not read`() {
        fun file(declaration: String) = "<?xml version=\"1.0\"$declaration?><plist version=\"1.0\"><true/></plist>".toByteArray()
        for (name in listOf("UTF-8", "utf-8", "US-ASCII")) assertNull(error(file(" encoding=\"$name\"")), name)
        assertNull(error(file("")))
        for (name in listOf("ISO-8859-1", "UTF-16", "UTF-7", "windows-1252")) {
            assertEquals(PlistError.UNSUPPORTED, error(file(" encoding=\"$name\"")), name)
            assertEquals(PlistError.UNSUPPORTED, error(file(" encoding = '$name'")), name)
        }
    }

    @Test
    fun `a name with a prefix is no element of a property list`() {
        val bytes = "<plist version=\"1.0\" xmlns:x=\"u\"><x:true/></plist>".toByteArray()
        assertEquals(PlistError.MALFORMED, error(bytes))
    }

    @Test
    fun `a huge number of namespace declarations is refused`() {
        val many = (100_000 until 310_000).joinToString("") { " xmlns:a$it=\"u\"" }
        assertEquals(PlistError.MALFORMED, error("<plist version=\"1.0\"$many><true/></plist>".toByteArray()))
    }

    @Test
    fun `XML values are counted against their limit`() {
        val bytes = xml("<array><true/><true/><true/></array>")
        assertNull(error(bytes, PlistLimits(maxValues = 4)))
        assertEquals(PlistError.TOO_MANY_VALUES, error(bytes, PlistLimits(maxValues = 3)))
    }

    @Test
    fun `XML work is counted against the budget`() {
        // The dictionary 1, the key 3, the string 1 and its text 4.
        val bytes = xml("<dict><key>ab</key><string>abc</string></dict>")
        assertEquals(9, Plist.read(bytes).steps)
        assertNull(error(bytes, PlistLimits(maxSteps = 9)))
        assertEquals(PlistError.BUDGET, error(bytes, PlistLimits(maxSteps = 8)))
    }

    @Test
    fun `a circle is an error`() {
        val self = Bplist()
        self.add(self.array(0))
        assertEquals(PlistError.CIRCLE, error(self.bytes()))
        val two = Bplist()
        two.add(two.array(1))
        two.add(two.dict(2 to 0))
        two.add(two.text("k"))
        assertEquals(PlistError.CIRCLE, error(two.bytes()))
    }

    @Test
    fun `a billion repeats are refused after few steps`() {
        val b = Bplist()
        for (level in 0 until 9) b.add(b.array(*IntArray(10) { level + 1 }))
        b.add(b.text("x"))
        val result = Plist.read(b.bytes())
        assertEquals(PlistError.TOO_MANY_VALUES, result.error)
        assertNull(result.root)
        // Ten objects, ninety references, one character.
        assertEquals(101, result.steps)
    }

    @Test
    fun `many offsets to one large array use up the budget`() {
        val b = Bplist()
        b.add(b.array(*IntArray(1000) { it + 1 }))
        b.add(b.array(*IntArray(1000) { 1001 }))
        b.add(b.text("x"))
        // Objects 1 to 1000 all start where object 1 starts.
        val bytes = b.bytes { at -> listOf(at[0]) + List(1000) { at[1] } + at[2] }
        val result = Plist.read(bytes, PlistLimits(maxValues = Long.MAX_VALUE, maxSteps = 5000))
        assertEquals(PlistError.BUDGET, result.error)
        assertEquals(5001, result.steps)
    }

    @Test
    fun `a container larger than the value limit is refused before it is read`() {
        val b = Bplist()
        b.add(b.array(*IntArray(1000) { 1 }))
        b.add(b.text("x"))
        val result = Plist.read(b.bytes(), PlistLimits(maxValues = 1000))
        assertEquals(PlistError.TOO_MANY_VALUES, result.error)
        assertEquals(1, result.steps)
        assertNull(error(b.bytes(), PlistLimits(maxValues = 1001)))
    }

    @Test
    fun `depth is limited, also through a shared object`() {
        fun chain(depth: Int): ByteArray {
            val b = Bplist()
            for (i in 0 until depth - 1) b.add(b.array(i + 1))
            b.add(b.text("x"))
            return b.bytes()
        }
        assertNull(error(chain(64)))
        assertEquals(PlistError.TOO_DEEP, error(chain(65)))
        assertEquals(PlistError.TOO_DEEP, error(chain(60_000), PlistLimits(maxValues = Long.MAX_VALUE)))
        // The array of object 1 is read at depth 2 first, and is then too deep under objects 2 and 3.
        val b = Bplist()
        b.add(b.array(1, 2))
        b.add(b.array(4))
        b.add(b.array(3))
        b.add(b.array(1))
        b.add(b.text("x"))
        assertNull(error(b.bytes(), PlistLimits(maxDepth = 5)))
        assertEquals(PlistError.TOO_DEEP, error(b.bytes(), PlistLimits(maxDepth = 4)))
        assertEquals(PlistError.TOO_DEEP, error(xml("<array>".repeat(100_000) + "</array>".repeat(100_000))))
        assertNull(error(xml("<array>".repeat(64) + "</array>".repeat(64))))
        assertEquals(PlistError.TOO_DEEP, error(xml("<array>".repeat(65) + "</array>".repeat(65))))
    }

    @Test
    fun `offsets, references and counts outside the file`() {
        fun one(change: Bplist.() -> ByteArray) = Bplist().change()
        val cases = mapOf(
            "offset past the end" to one { add(text("a")); bytes { listOf(1_000_000L) } },
            "offset in the header" to one { add(text("a")); bytes { listOf(3L) } },
            "top past the table" to one { add(text("a")); bytes(top = 1) },
            "reference past the table" to one { add(array(7)); bytes() },
            "string longer than the file" to one { add(byteArrayOf(0x5F, 0x13, 127, -1, -1, -1, -1, -1, -1, -1)); bytes() },
            "array longer than the file" to one { add(byteArrayOf(0xAF.toByte(), 0x13, 127, -1, -1, -1, -1, -1, -1, -1)); bytes() },
            "negative count" to one { add(byteArrayOf(0x4F, 0x13, -1, -1, -1, -1, -1, -1, -1, -1)); bytes() },
            "key that is no text" to one { add(dict(1 to 1)); add(array()); bytes() },
            "not ASCII" to one { add(byteArrayOf(0x51, -1)); bytes() },
        )
        for ((name, bytes) in cases) assertEquals(PlistError.MALFORMED, error(bytes), name)
        val huge = Bplist().apply { add(text("a")) }.bytes()
        for (at in listOf(huge.size - 24, huge.size - 8)) {
            val copy = huge.clone().also { it[at] = 127 }
            assertEquals(PlistError.MALFORMED, error(copy), "trailer byte $at")
        }
        assertEquals(PlistError.UNSUPPORTED, error(Bplist().apply { add(byteArrayOf(0x80.toByte(), 1)) }.bytes()))
    }

    @Test
    fun `a file cut off at every byte`() {
        for (name in listOf("livecontainer.bplist", "livecontainer.xml")) {
            val full = resource(name)
            val last = if (name.endsWith("xml")) String(full).trimEnd().length else full.size
            for (size in 0 until last) assertNotNull(error(full.copyOf(size)), "$name cut to $size")
        }
    }

    @Test
    fun `the file size is limited`() {
        val bytes = xml("<true/>")
        assertNull(error(bytes, PlistLimits(maxBytes = bytes.size)))
        assertEquals(PlistError.TOO_LARGE, error(bytes, PlistLimits(maxBytes = bytes.size - 1)))
        assertEquals(PlistError.UNKNOWN_FORMAT, error("{ a = b; }".toByteArray()))
        assertEquals(PlistError.UNKNOWN_FORMAT, error(ByteArray(0)))
        assertEquals(PlistError.UNSUPPORTED, error("bplist15".toByteArray() + ByteArray(40)))
    }

    @Test
    fun `only the plain Apple DOCTYPE, nothing from outside, no entities`() {
        assertNull(error(xml("<true/>")))
        assertNull(error(xml("<true/>", "")))
        assertNull(error(byteArrayOf(-17, -69, -65) + xml("<true/>")))
        assertNull(error(xml("<true/>", "<!-- a comment -->\n$APPLE_DOCTYPE")))
        var bomb = "<!ENTITY a \"aaaaaaaaaa\">"
        for (c in 'b'..'j') bomb += "<!ENTITY $c \"" + "&${c - 1};".repeat(10) + "\">"
        val refused = mapOf(
            "entity bomb" to xml("<string>&j;</string>", "<!DOCTYPE plist [$bomb]>"),
            "bomb behind the Apple ids" to xml("<string>&j;</string>", APPLE_DOCTYPE.dropLast(1) + " [$bomb]>"),
            "external entity" to xml("<string>&e;</string>", "<!DOCTYPE plist [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>"),
            "external DTD" to xml("<true/>", "<!DOCTYPE plist SYSTEM \"http://example.com/x.dtd\">"),
            "other public id" to xml("<true/>", APPLE_DOCTYPE.replace("Apple", "Other")),
            "other system id" to xml("<true/>", APPLE_DOCTYPE.replace("www.apple.com", "example.com")),
            "two doctypes" to xml("<true/>", "$APPLE_DOCTYPE\n$APPLE_DOCTYPE"),
        )
        for ((name, bytes) in refused) assertEquals(PlistError.DOCTYPE, error(bytes), name)
        assertEquals(PlistError.MALFORMED, error(xml("<string>&unknown;</string>")))
    }

    @Test
    fun `XML that is no property list`() {
        val cases = mapOf(
            "other root" to "<html/>".toByteArray(),
            "no value" to xml(""),
            "two values" to xml("<true/><true/>"),
            "key without value" to xml("<dict><key>a</key></dict>"),
            "value without key" to xml("<dict><true/></dict>"),
            "two keys" to xml("<dict><key>a</key><key>b</key><true/></dict>"),
            "key in array" to xml("<array><key>a</key></array>"),
            "unknown element" to xml("<set/>"),
            "element inside text" to xml("<string>a<true/></string>"),
            "text between values" to xml("<array>a</array>"),
            "bad integer" to xml("<integer>one</integer>"),
            "bad base64" to xml("<data>!!</data>"),
            "bad date" to xml("<date>today</date>"),
            "not UTF-8" to "<plist><string>".toByteArray() + byteArrayOf(-1) + "</string></plist>".toByteArray(),
        )
        for ((name, bytes) in cases) assertEquals(PlistError.MALFORMED, error(bytes), name)
    }

    @Test
    fun `a key that is there twice`() {
        val expected = PValue.Dict(mapOf("a" to PValue.Twice, "b" to PValue.Bool(true)))
        assertEquals(expected, root(xml("<dict><key>a</key><true/><key>b</key><true/><key>a</key><false/></dict>")))
        val b = Bplist()
        b.add(b.dict(1 to 3, 2 to 3, 1 to 3))
        b.add(b.text("a"))
        b.add(b.text("b"))
        b.add(byteArrayOf(9))
        assertEquals(expected, root(b.bytes()))
    }
}

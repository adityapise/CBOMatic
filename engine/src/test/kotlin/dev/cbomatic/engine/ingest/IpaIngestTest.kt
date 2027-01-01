package dev.cbomatic.engine.ingest

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.Limits
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.io.TempDir

/** IPA reading (I03a): containers, programs, and what a hostile archive gets. */
class IpaIngestTest {
    @TempDir
    lateinit var dir: Path

    private val app = "Payload/App.app/"
    private val ext = "${app}PlugIns/Share.appex/"
    private val kit = "${app}Frameworks/Kit.framework/"
    private val macho = byteArrayOf(0xCF.toByte(), 0xFA.toByte(), 0xED.toByte(), 0xFE.toByte(), 12, 0, 0, 1)
    private val plist = "bplist00".toByteArray()

    private fun ipa(): ZipBuilder = ZipBuilder().add("${app}Info.plist", plist).add("${app}App", macho)

    private fun ZipBuilder.link(name: String, target: String): ZipBuilder = add(name, target.toByteArray(), ZipBuilder.STORED) { unixMode = 0xA1FF }

    private fun open(zip: ZipBuilder, limits: Limits = IngestTestSupport.limits()): IpaIngest.Opened =
        IpaIngest.open(IngestTestSupport.write(dir, zip, "a.ipa"), limits)

    private fun refused(zip: ZipBuilder, detail: String, limits: Limits = IngestTestSupport.limits()) {
        val e = assertFailsWith<IngestException> { open(zip, limits).close() }
        assertEquals("CBM-E001" to detail, e.code to e.detail)
    }

    private fun IpaIngest.Opened.signal(code: String) = signals.filter { it.code == code }

    private fun IpaIngest.Opened.layout() = containers.map { "${it.type} ${it.id}" }

    private fun IpaIngest.Opened.found() = programs.map { it.name }

    private fun IpaIngest.Opened.anomalies() = signal("ANOMALOUS-INPUT").map { it.detail to it.entries }

    // Real files.

    private fun repoRoot(): Path =
        generateSequence(Path.of("").toAbsolutePath()) { it.parent }.first { Files.exists(it.resolve("settings.gradle.kts")) }

    @Test
    fun `the three test IPAs give the app, its framework and both programs, without a signal`() {
        for (name in listOf("a", "b", "c")) {
            val file = repoRoot().resolve("analyzers/src/test/resources/macho/$name.ipa")
            IpaIngest.open(file, IngestTestSupport.limits()).use { o ->
                val root = "Payload/CryptoProbe.app/"
                assertEquals(listOf("APP $root", "FRAMEWORK ${root}Frameworks/ProbeKit.framework/"), o.layout(), name)
                assertEquals(
                    listOf(
                        IpaProgram(root, "${root}CryptoProbe"),
                        IpaProgram("${root}Frameworks/ProbeKit.framework/", "${root}Frameworks/ProbeKit.framework/ProbeKit"),
                    ),
                    o.programs, name,
                )
                assertEquals(emptyList(), o.signals, name)
                assertEquals(emptyList(), o.diagnostics, name)
            }
        }
    }

    private fun public(name: String): Path? =
        System.getenv("CBOMATIC_IOS_PUBLIC")?.let { Path.of(it, name) }?.takeIf { Files.exists(it) }

    @Test
    fun `LiveContainer has three extensions, its frameworks, and dylibs that belong to the app`() {
        val file = public("LiveContainer.ipa")
        assumeTrue(file != null, "public apps are not in the repository")
        IpaIngest.open(checkNotNull(file), IngestTestSupport.limits()).use { o ->
            val root = "Payload/LiveContainer.app/"
            val extensions = listOf("LaunchAppExtension", "LiveProcess", "ShareExtension")
            val frameworks = listOf("CydiaSubstrate", "LiveContainerShared", "LiveContainerSwiftUI", "OpenSSL")
            assertEquals(
                listOf("APP $root") + frameworks.map { "FRAMEWORK ${root}Frameworks/$it.framework/" } +
                    extensions.map { "EXTENSION ${root}PlugIns/$it.appex/" },
                o.layout(),
            )
            val expected = frameworks.map { "${root}Frameworks/$it.framework/$it" } +
                listOf("TestJITLess", "TweakLoader", "ZSign").map { "${root}Frameworks/$it.dylib" } +
                "${root}LiveContainer" + extensions.map { "${root}PlugIns/$it.appex/$it" }
            assertEquals(expected.sorted(), o.found())
            assertEquals(3, o.programs.count { it.container == root && it.name.endsWith(".dylib") })
            assertEquals(emptyList(), o.signals)
        }
    }

    @Test
    fun `SideStore has one extension and an OpenSSL framework`() {
        val file = public("SideStore.ipa")
        assumeTrue(file != null, "public apps are not in the repository")
        IpaIngest.open(checkNotNull(file), IngestTestSupport.limits()).use { o ->
            val root = "Payload/SideStore.app/"
            assertEquals(
                listOf("APP $root", "FRAMEWORK ${root}Frameworks/OpenSSL.framework/", "EXTENSION ${root}PlugIns/AltWidgetExtension.appex/"),
                o.layout(),
            )
            assertEquals(
                listOf("${root}Frameworks/OpenSSL.framework/OpenSSL", "${root}PlugIns/AltWidgetExtension.appex/AltWidgetExtension", "${root}SideStore"),
                o.found(),
            )
            assertEquals(emptyList(), o.signals)
        }
    }

    // Containers and programs.

    @Test
    fun `a file belongs to the innermost container only`() {
        val zip = ipa().add("${app}res.txt", plist)
            .add("${app}Extensions/Intent.appex/Intent", macho)
            .add("${ext}Share", macho)
            .add("${ext}Frameworks/In.framework/In", macho)
            .add("${kit}Kit", macho)
            .add("${app}Frameworks/plain.dylib", macho)
        open(zip).use { o ->
            assertEquals(
                listOf("APP $app", "EXTENSION ${app}Extensions/Intent.appex/", "FRAMEWORK $kit", "EXTENSION $ext", "FRAMEWORK ${ext}Frameworks/In.framework/"),
                o.layout(),
            )
            assertEquals(listOf("${app}App", "${app}Frameworks/plain.dylib", "${app}Info.plist", "${app}res.txt"), o.containers.first().files)
            assertEquals(listOf("${ext}Share"), o.containers.first { it.id == ext }.files)
            assertEquals(
                listOf(app, "${app}Extensions/Intent.appex/", kit, app, "${ext}Frameworks/In.framework/", ext),
                o.programs.map { it.container },
            )
        }
    }

    @Test
    fun `programs are found by their first bytes, a Java class is none`() {
        fun be(vararg words: Long) = words.flatMap { w -> listOf(24, 16, 8, 0).map { (w ushr it).toByte() } }.toByteArray()
        val zip = ipa()
            .add("${app}thin32", be(0xCEFAEDFE))
            .add("${app}swapped", be(0xFEEDFACF))
            .add("${app}fat", be(0xCAFEBABE, 2))
            .add("${app}fat64", be(0xCAFEBABF, 2))
            .add("${app}Main.class", be(0xCAFEBABE, 61))
            .add("${app}old.class", be(0xCAFEBABE, 0x0003002D))
            .add("${app}cut", be(0xCAFEBABE))
            .add("${app}short", byteArrayOf(0xCF.toByte(), 0xFA.toByte()))
            .add("${app}lib.a", "!<arch>\n".toByteArray())
        open(zip).use { o -> assertEquals(listOf("App", "fat", "fat64", "swapped", "thin32").map { app + it }.sorted(), o.found()) }
    }

    @Test
    fun `folders that are not scanned are named in one signal, code in them lowers coverage`() {
        val zip = ipa().add("SwiftSupport/iphoneos/libswiftCore.dylib", macho).add("Symbols/x.symbols", plist)
            .add("${app}Watch/W.app/Info.plist", plist).add("${app}Watch/W.app/W", macho)
        open(zip).use { o ->
            val s = o.signal("IPA-NOT-SCANNED").single()
            assertEquals(CoverageLevel.REDUCED, s.affects)
            assertEquals("not scanned: Payload/App.app/Watch, SwiftSupport, Symbols", s.detail)
            assertEquals(listOf("Payload/App.app/Watch", "SwiftSupport", "Symbols"), s.entries)
            assertEquals(listOf("${app}App"), o.found())
            assertEquals(listOf("APP $app"), o.layout())
        }
    }

    @Test
    fun `not scanned folders without unread code do not lower coverage`() {
        val zip = ipa().add("SwiftSupport/iphoneos/libswiftCore.dylib", macho).add("${app}AppClips/C.app/Info.plist", plist)
            .add("iTunesArtwork", plist)
        open(zip).use { o -> assertEquals(listOf(null), o.signal("IPA-NOT-SCANNED").map { it.affects }) }
    }

    @Test
    fun `code in an app clip, in an unknown folder, beside the app or at the top lowers coverage`() {
        for (name in listOf("${app}AppClips/C.app/C", "Extra/tool", "Payload/other/tool", "tool")) {
            open(ipa().add(name, macho)).use { o ->
                assertEquals(listOf(CoverageLevel.REDUCED), o.signal("IPA-NOT-SCANNED").map { it.affects }, name)
                assertEquals(listOf("${app}App"), o.found(), name)
            }
        }
    }

    // Files that are never opened.

    @Test
    fun `the account file and the provisioning profile are never opened and are hidden`() {
        val zip = ipa()
        for (name in listOf("iTunesMetadata.plist", "${app}embedded.mobileprovision", "${ext}embedded.mobileprovision")) {
            // Encrypted and not inflatable: opening or needing it would fail.
            zip.add(name, plist) {
                flags = ZipBuilder.ENCRYPTED_FLAG
                rawPayload = byteArrayOf(-1, -1, -1)
            }
        }
        open(zip).use { o ->
            assertEquals(sortedSetOf("${app}embedded.mobileprovision", "${ext}embedded.mobileprovision", "iTunesMetadata.plist"), o.hidden)
            assertTrue(o.containers.flatMap { it.files }.none { it in o.hidden })
        }
    }

    @Test
    fun `an SC_Info folder says that this looks like an App Store file`() {
        open(ipa().add("${app}SC_Info/App.sinf", plist)).use { o ->
            val s = o.signal("IPA-APP-STORE").single()
            assertEquals("looks like an App Store file; scan your own build" to null, s.detail to s.affects)
        }
    }

    // Hostile archives.

    @Test
    fun `two apps are refused`() {
        refused(ipa().add("Payload/Other.app/Info.plist", plist), "IPA-TWO-APPS")
        refused(ipa().add("Payload/app.app/Info.plist", plist), "IPA-TWO-APPS")
    }

    @Test
    fun `no app is refused`() {
        refused(ZipBuilder().add("Payload/readme", plist), "IPA-NO-APP")
        refused(ZipBuilder().add("Payload/App.app", plist), "IPA-NO-APP")
    }

    @Test
    fun `an app without Info plist is refused`() {
        refused(ZipBuilder().add("${app}App", macho), "IPA-NO-INFO-PLIST")
        refused(ZipBuilder().add("${app}info.plist", plist), "IPA-NO-INFO-PLIST")
    }

    @Test
    fun `dot-dot, absolute, backslash, dot and empty segments are refused`() {
        refused(ipa().add("Payload/../x", plist), "ZIP-NAME-DOTDOT")
        refused(ipa().add("/etc/x", plist), "ZIP-NAME-ABSOLUTE")
        refused(ipa().add("Payload\\App.app\\x", plist), "ZIP-NAME-BACKSLASH")
        refused(ipa().add("${app}./Info.plist", plist), "IPA-NAME-SEGMENT")
        refused(ipa().add("Payload//x", plist), "IPA-NAME-SEGMENT")
    }

    @Test
    fun `a duplicate Info plist is refused`() = refused(ipa().add("${app}Info.plist", plist), "ZIP-DUPLICATE")

    @Test
    fun `a file that is also a folder is refused`() {
        refused(ipa().add("${app}res", plist).add("${app}res/x", plist), "IPA-DIRECTORY-CONFLICT")
        refused(ipa().add("${app}res/", ByteArray(0)).add("${app}res", plist), "IPA-DIRECTORY-CONFLICT")
    }

    @Test
    fun `info plist in another case beside Info plist is a signal`() {
        open(ipa().add("${app}info.plist", plist)).use { o ->
            assertEquals(listOf("IPA-CASE-NAMES" to listOf("${app}info.plist")), o.anomalies())
        }
    }

    @Test
    fun `folders that differ only in case are a signal`() {
        open(ipa().add("${app}Res/a", plist).add("${app}res/b", plist)).use { o ->
            assertEquals(listOf("IPA-CASE-NAMES" to listOf("${app}res")), o.anomalies())
        }
    }

    @Test
    fun `a link as the program is refused`() {
        val noProgram = { ZipBuilder().add("${app}Info.plist", plist) }
        refused(noProgram().link("${app}App", "other"), "IPA-LINK-PROGRAM")
        refused(ipa().link("${ext}Share", "../../App"), "IPA-LINK-PROGRAM")
        refused(ipa().link("${kit}Kit", "Versions/A/Kit"), "IPA-LINK-PROGRAM")
    }

    @Test
    fun `a link as Info plist is refused`() {
        refused(ZipBuilder().link("${app}Info.plist", "x").add("${app}App", macho), "IPA-LINK-INFO-PLIST")
        refused(ipa().link("${ext}Info.plist", "x"), "IPA-LINK-INFO-PLIST")
    }

    @Test
    fun `a link out of the archive is not followed and is named`() {
        open(ipa().link("${app}data", "../../../../etc/passwd")).use { o ->
            val s = o.signal("IPA-LINK").single()
            assertEquals(listOf("${app}data") to CoverageLevel.REDUCED, s.entries to s.affects)
            assertTrue("passwd" !in s.detail)
            assertTrue("${app}data" in o.hidden)
            assertEquals(listOf("${app}App"), o.found())
        }
    }

    @Test
    fun `300000 entries are read, one more is refused`() {
        open(ipa().fillTo(300_000)).use { o -> assertEquals(listOf("${app}App"), o.found()) }
        refused(ipa().fillTo(300_001), "LIMIT-ENTRIES")
    }

    @Test
    fun `a zip bomb in a framework is a limit hit, not a program`() {
        open(ipa().add("${kit}Kit", macho + ByteArray(8 shl 20))).use { o ->
            val s = o.signal("LIMIT-HIT").single()
            assertEquals("LIMIT-RATIO" to listOf("${kit}Kit"), s.detail to s.entries)
            assertEquals(listOf("LIMIT-RATIO" to listOf("${kit}Kit")), o.diagnostics.map { it.code to it.affectedFiles })
            assertEquals(listOf("${app}App"), o.found())
        }
    }

    @Test
    fun `a file over the entry limit is a limit hit`() {
        open(ipa().add("${app}big", macho + ByteArray(2048) { it.toByte() }), IngestTestSupport.limits("max-entry" to "1k")).use { o ->
            assertEquals(listOf("LIMIT-ENTRY" to listOf("${app}big")), o.diagnostics.map { it.code to it.affectedFiles })
        }
    }

    @Test
    fun `an extension inside an extension is a signal and its files stay in the outer one`() {
        val inner = "${ext}PlugIns/In.appex/"
        open(ipa().add("${ext}Share", macho).add("${inner}In", macho)).use { o ->
            assertEquals(listOf("IPA-NESTED-EXTENSION" to listOf(inner.removeSuffix("/"))), o.anomalies())
            assertEquals(listOf("APP $app", "EXTENSION $ext"), o.layout())
            assertEquals(ext, o.programs.single { it.name == "${inner}In" }.container)
        }
    }

    // Zip codes (the table in IpaIngest).

    @Test
    fun `an encrypted or unknown-method file that is needed is refused`() {
        refused(ipa().add("${app}x", plist) { flags = ZipBuilder.ENCRYPTED_FLAG }, "ZIP-ENCRYPTED-ENTRY")
        refused(ipa().add("${app}x", plist, 12) { rawPayload = plist }, "ZIP-UNKNOWN-METHOD")
    }

    @Test
    fun `an encrypted file that is not needed is a signal`() {
        open(ipa().add("Symbols/x", plist) { flags = ZipBuilder.ENCRYPTED_FLAG }).use { o ->
            assertEquals(listOf("ZIP-ENCRYPTED-ENTRY" to listOf("Symbols/x")), o.anomalies())
        }
    }

    @Test
    fun `zip tricks that show another reader other files are refused`() {
        refused(ipa().apply { trailing = byteArrayOf(1) }, "ZIP-TRAILING-BYTES")
        refused(ipa().apply { cdGap = byteArrayOf(1, 2, 3, 4) }, "ZIP-CD-GAP")
        refused(ipa().add("${app}x", plist).apply { eocdEntryCount = 2 }, "ZIP-CD-COUNT")
        refused(ipa().add("${app}x", plist) { localName = "${app}y".toByteArray() }, "ZIP-NAME-MISMATCH")
        refused(ipa().add("${app}x", plist) { localCrc = 1 }, "ZIP-LOCAL-MISMATCH")
        refused(ipa().add("${app}x", plist, ZipBuilder.STORED) { containsNext = true }.add("${app}y", plist, ZipBuilder.STORED), "ZIP-OVERLAP")
    }

    @Test
    fun `a preamble is refused, the first local header must be listed`() {
        refused(ipa().apply { preamble = byteArrayOf(1, 2, 3, 4) }, "ZIP-LOCAL-GAP")
        refused(ipa().apply { preamble = hiddenRecord("${app}App", macho) }, "ZIP-LOCAL-GAP")
    }

    @Test
    fun `a local record that the directory does not list is refused`() {
        val hidden = ZipBuilder().hiddenRecord("${app}App", macho)
        for (before in listOf(hidden, ByteArray(70_000) + hidden)) {
            refused(ipa().add("${app}x", plist) { after = before }.add("${app}y", plist), "ZIP-LOCAL-GAP")
            refused(ipa().add("${app}x", plist) { after = before }, "ZIP-LOCAL-GAP")
            refused(ipa().add("${app}x", plist) { dataDescriptor = true; after = before }, "ZIP-LOCAL-GAP")
        }
    }

    /** What a streaming reader takes as the end of an entry, followed by an entry that the directory does not list. */
    private fun endAndHidden(data: ByteArray, compressed: Int): ByteArray {
        val descriptor = java.nio.ByteBuffer.allocate(16).order(java.nio.ByteOrder.LITTLE_ENDIAN)
            .putInt(0x08074b50).putInt(ZipBuilder.crc(data).toInt()).putInt(compressed).putInt(data.size).array()
        return descriptor + ZipBuilder().hiddenRecord("${app}App", macho)
    }

    @Test
    fun `a local record inside the data of a deflated entry, after the end of its stream, is refused`() {
        val packed = ZipBuilder.deflate(plist)
        refused(ipa().add("${app}x", plist) { dataDescriptor = true; rawPayload = packed + endAndHidden(plist, packed.size) }, "ZIP-LOCAL-GAP")
    }

    @Test
    fun `a local record inside the data of a stored entry with a descriptor is refused`() {
        val data = plist + endAndHidden(plist, plist.size)
        refused(ipa().add("${app}x", data, ZipBuilder.STORED) { dataDescriptor = true }, "ZIP-LOCAL-GAP")
    }

    @Test
    fun `a local compressed size that is neither 0 nor the directory's is refused`() {
        refused(ipa().add("${app}x", plist, ZipBuilder.STORED) { dataDescriptor = true; localDescriptorCompressedSize = 1 }, "ZIP-LOCAL-MISMATCH")
        open(ipa().add("${app}x", plist, ZipBuilder.STORED) { dataDescriptor = true; localDescriptorCompressedSize = plist.size.toLong() }).close()
    }

    @Test
    fun `the signature by chance inside a deflate stream stays open`() {
        val data = "PK\u0003\u0004 by chance".toByteArray()
        // Level 0 keeps the bytes as they are, inside one deflate stream.
        val deflater = java.util.zip.Deflater(java.util.zip.Deflater.NO_COMPRESSION, true)
        deflater.setInput(data)
        deflater.finish()
        val packed = ByteArray(128).let { it.copyOf(deflater.deflate(it)) }
        deflater.end()
        assertTrue(packed.size > data.size)
        open(ipa().add("${app}x", data) { dataDescriptor = true; rawPayload = packed }).use { o -> assertEquals(emptyList(), o.signals) }
    }

    @Test
    fun `padding without a local header and data descriptors are allowed`() {
        open(ipa().add("${app}x", plist) { after = ByteArray(4096) }.add("${app}y", plist) { dataDescriptor = true }).use { o ->
            assertEquals(emptyList(), o.signals)
        }
    }

    @Test
    fun `a local header with another method or encrypted flag is refused`() {
        refused(ipa().add("${app}x", plist, ZipBuilder.STORED) { localMethod = ZipBuilder.DEFLATED }, "ZIP-LOCAL-MISMATCH")
        refused(ipa().add("${app}x", plist) { localFlags = ZipBuilder.UTF8_FLAG or ZipBuilder.ENCRYPTED_FLAG }, "ZIP-LOCAL-MISMATCH")
    }

    private fun unicodePath(name: String): ByteArray {
        val b = name.toByteArray()
        return byteArrayOf(0x75, 0x70, (b.size + 5).toByte(), 0, 1, 0, 0, 0, 0) + b
    }

    @Test
    fun `a Unicode path field with another name is refused, an equal one is not`() {
        refused(ipa().add("${app}x", plist) { cdExtra = unicodePath("${app}App") }, "ZIP-UNICODE-PATH")
        refused(ipa().add("${app}x", plist) { localExtra = unicodePath("${app}App") }, "ZIP-UNICODE-PATH")
        refused(ipa().add("${app}x", plist) { cdExtra = byteArrayOf(0x75, 0x70, 1, 0, 1) }, "ZIP-UNICODE-PATH")
        open(ipa().add("${app}x", plist) { cdExtra = unicodePath("${app}x"); localExtra = unicodePath("${app}x") }).close()
    }

    @Test
    fun `a folder entry that holds bytes or is a link is refused`() {
        val folder = "${app}Frameworks/x.dylib/"
        refused(ipa().add(folder, macho), "IPA-FOLDER-ENTRY")
        refused(ipa().add(folder, macho, ZipBuilder.STORED), "IPA-FOLDER-ENTRY")
        refused(ipa().add(folder, ByteArray(0), ZipBuilder.STORED) { unixMode = 0xA1FF }, "IPA-FOLDER-ENTRY")
        open(ipa().add(folder, ByteArray(0)).add("${app}y/", ByteArray(0), ZipBuilder.STORED) { unixMode = 0x41ED }).close()
    }

    @Test
    fun `a profile or account file outside the usual folders lowers coverage and stays closed`() {
        val secret = "SECRET-VALUE".toByteArray()
        val odd = listOf("${kit}embedded.mobileprovision", "${app}sub/iTunesMetadata.plist", "x/embedded.mobileprovision")
        val zip = ipa()
        (odd + listOf("${app}embedded.mobileprovision", "${ext}embedded.mobileprovision", "iTunesMetadata.plist")).forEach { zip.add(it, secret) }
        open(zip).use { o ->
            val s = o.signal("IPA-NOT-OPENED").single()
            assertEquals(odd.sorted() to CoverageLevel.REDUCED, s.entries to s.affects)
            assertTrue(o.hidden.containsAll(odd))
            assertTrue(o.signals.none { "SECRET" in it.detail })
        }
    }

    @Test
    fun `only the first differently cased folder of a name is kept`() {
        val deep = (1..40).joinToString("/") { "d$it" }
        val zip = ipa().add("$app$deep/a", plist).add("$app${deep.uppercase()}/a", plist).add("$app${deep.uppercase()}/b", plist)
        open(zip).use { o ->
            val entries = o.anomalies().single { it.first == "IPA-CASE-NAMES" }.second
            assertEquals(listOf("${app}D1"), entries)
        }
    }

    @Test
    fun `a link mode counts from Unix and macOS, from another host it is refused`() {
        fun zip(host: Int) = ipa().add("${app}l", "x".toByteArray(), ZipBuilder.STORED) { unixMode = 0xA1FF; madeByHost = host }
        open(zip(19)).use { o -> assertEquals(listOf("${app}l"), o.signal("IPA-LINK").single().entries) }
        refused(zip(0), "IPA-LINK-HOST")
        refused(zip(10), "IPA-LINK-HOST")
    }

    @Test
    fun `a link whose bytes are a program is refused`() {
        refused(ipa().add("${app}l", macho, ZipBuilder.STORED) { unixMode = 0xA1FF }, "IPA-LINK-PROGRAM")
    }

    @Test
    fun `a file that nobody reads is no limit hit, a property list is`() {
        open(ipa().addZeros("${app}asset", 8)).use { o -> assertEquals(emptyList(), o.diagnostics) }
        open(ipa().add("${app}big", ByteArray(2048) { it.toByte() }), IngestTestSupport.limits("max-entry" to "1k")).use { o ->
            assertEquals(emptyList(), o.diagnostics)
        }
        open(ZipBuilder().addZeros("${app}Info.plist", 8).add("${app}App", macho)).use { o ->
            assertEquals(listOf("LIMIT-RATIO" to listOf("${app}Info.plist")), o.diagnostics.map { it.code to it.affectedFiles })
        }
    }

    @Test
    fun `the WatchKit stub folder of an export does not lower coverage`() {
        open(ipa().add("WatchKitSupport2/WK", macho)).use { o -> assertEquals(listOf(null), o.signal("IPA-NOT-SCANNED").map { it.affects }) }
    }

    @Test
    fun `not a zip and an empty zip are refused as iOS input`() {
        val e = assertFailsWith<IngestException> { IpaIngest.open(IngestTestSupport.write(dir, ByteArray(40), "a.ipa"), IngestTestSupport.limits()) }
        assertEquals("CBM-E001" to "ZIP-NO-EOCD", e.code to e.detail)
        refused(ZipBuilder(), "ZIP-EMPTY")
    }

    @Test
    fun `ingest still refuses an IPA`() {
        val path = IngestTestSupport.write(dir, ipa(), "a.ipa")
        IngestTestSupport.rejected(path, "CBM-E001", "INPUT-IPA")
    }
}

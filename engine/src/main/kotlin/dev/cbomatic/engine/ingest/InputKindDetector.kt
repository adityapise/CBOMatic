package dev.cbomatic.engine.ingest

import dev.cbomatic.api.InputKind

/** Input type by content, in the A.19 table order. */
public object InputKindDetector {
    private val AXML_MAGIC = byteArrayOf(0x03, 0x00, 0x08, 0x00)
    private const val MANIFEST = "AndroidManifest.xml"

    /**
     * AAR and JAR scanning is switched off in v0.1.2 and arrives with v0.2 (owner, 28 Dec 2026): such a file is refused
     * as in v0.1.1. Only test code sets this; no option, property, environment variable or file reaches it. v0.2 also
     * brings back the texts of CBM-E002, CBM-E008, CBM-W012 and of the help, the docs, and D8 into the zip.
     */
    @Volatile
    public var scanLibraries: Boolean = false

    /** Returns APK, APKS or AAB (AAR or JAR only with [scanLibraries]), or throws [IngestException] with the row's code. */
    public fun detect(z: ZipArchive): InputKind {
        val names = z.entries.map { it.name }
        val root = names.filter { '/' !in it }.toSet()
        return when {
            "BundleConfig.pb" in root && names.any { Regex("^[^/]+/manifest/AndroidManifest\\.xml$").matches(it) } -> InputKind.AAB
            "toc.pb" in root && names.any { it.endsWith(".apk") } -> InputKind.APKS
            MANIFEST in root && isAxml(z, MANIFEST) -> InputKind.APK
            names.any { Regex("^Payload/[^/]+\\.app/").containsMatchIn(it) } ->
                throw IngestException(IngestCodes.IPA, "INPUT-IPA", "iOS is not supported")
            "manifest.json" in root && root.any { it.endsWith(".apk") } && "toc.pb" !in root ->
                throw IngestException(IngestCodes.XAPK, "INPUT-XAPK", "unzip and pass the APKs or the .apks set")
            MANIFEST in root && "classes.jar" in root -> library(InputKind.AAR, "AAR")
            MANIFEST !in root && names.any { it.endsWith(".class") } -> library(InputKind.JAR, "JAR")
            else -> throw IngestException(IngestCodes.UNKNOWN, "INPUT-UNKNOWN", "not an APK, .apks or AAB")
        }
    }

    private fun library(kind: InputKind, name: String): InputKind =
        if (scanLibraries) kind else throw IngestException(IngestCodes.AAR_JAR, "INPUT-$name", "$name input arrives in v0.2")

    /** The root manifest starts with the AXML magic; an unreadable manifest is decided by [NeededEntries]. */
    private fun isAxml(z: ZipArchive, name: String): Boolean {
        val e = z[name] ?: return false
        if (e.encrypted || !e.supportedMethod) return true
        return try {
            z.head(e, AXML_MAGIC.size).contentEquals(AXML_MAGIC)
        } catch (_: ZipLimitException) {
            false
        } catch (_: ZipEntryCorruptException) {
            false
        }
    }
}

/** Entries CBOMatic must read at the top level of each input kind (A.19; owner decision P04a). */
public object NeededEntries {
    public fun of(kind: InputKind, names: Collection<String>): Set<String> = when (kind) {
        InputKind.APK -> names.filter { it == "AndroidManifest.xml" || it == "resources.arsc" || it in dexChain(names, "") }.toSet()
        InputKind.AAB -> names.filter { n ->
            n == "BundleConfig.pb" || Regex("^[^/]+/manifest/AndroidManifest\\.xml$").matches(n) ||
                Regex("^[^/]+/resources\\.pb$").matches(n) || n in dexChain(names, "*")
        }.toSet()
        InputKind.APKS -> names.filter { it == "toc.pb" || it == "universal.apk" || Regex("^splits/[^/]+\\.apk$").matches(it) }.toSet()
        else -> emptySet()
    }

    /** ART's chain: `classes.dex`, `classes2.dex`, … until the first gap (M0-07). [prefix] "*" = per AAB module `m/dex/`. */
    public fun dexChain(names: Collection<String>, prefix: String): List<String> {
        val set = names.toSet()
        val dirs = if (prefix == "*") set.mapNotNull { Regex("^([^/]+/dex/)classes[0-9]*\\.dex$").find(it)?.groupValues?.get(1) }.distinct() else listOf(prefix)
        return dirs.flatMap { d ->
            generateSequence(1) { it + 1 }.map { i -> if (i == 1) "${d}classes.dex" else "${d}classes$i.dex" }.takeWhile { it in set }.toList()
        }
    }
}

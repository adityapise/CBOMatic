package dev.cbomatic.cli

import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.ElfBuilder
import dev.cbomatic.fixtures.HbcBomb
import dev.cbomatic.fixtures.HbcBuilder
import dev.cbomatic.fixtures.PbBuilder
import dev.cbomatic.fixtures.SigningBlockBuilder
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.android.AabProtoBuilder
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64

/**
 * The healthy app every hostile fixture starts from: a manifest, a resource table and one DEX file that defines every
 * manifest class and calls `Cipher.getInstance("AES/GCM/NoPadding")`. Scanned alone it has FULL coverage and exit 0,
 * so whatever a fixture's result shows comes from its hostile part.
 */
object BaseApp {
    val spec = AppSpec(nsc = emptyList())

    private const val AES_CALL = """
        const-string v0, "AES/GCM/NoPadding"
        invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
        return-void"""

    val dex: ByteArray by lazy {
        DexBuilder.dex(
            DexBuilder.cls("Lcom/example/bank/BankApp;"),
            DexBuilder.cls("Lcom/example/bank/MainActivity;", AES_CALL),
            DexBuilder.cls("Lcom/example/bank/SettingsActivity;"),
            DexBuilder.cls("Lcom/example/sync/SyncService;"),
        )
    }

    /** A DEX file with the one class [name], which uses DES: an algorithm that no other part of the app has. */
    fun dexWith(name: String): ByteArray = DexBuilder.dex(DexBuilder.cls(name, AES_CALL.replace("AES/GCM/NoPadding", "DES/CBC/PKCS5Padding")))

    fun apk(spec: AppSpec = this.spec): ZipBuilder = AxmlBuilder.apk(spec).zip.replace("classes.dex", dex)

    fun aab(): ZipBuilder = AabProtoBuilder.aab(spec, AxmlBuilder.apk(spec).ids).replace("base/dex/classes.dex", dex)

    /** An `.apks` whose `toc.pb` names [listed] and that holds [splits]. */
    fun apks(listed: List<String>, splits: Map<String, ByteArray>): ZipBuilder =
        ZipBuilder().add("toc.pb", PbBuilder.toc(listed)).apply { splits.forEach { (n, b) -> add(n, b) } }
}

/** What a hostile fixture must give. */
class Expected(
    val exit: Int,
    /** Coverage level; null for exit 2 (no outputs). */
    val level: String? = null,
    /** Every diagnostic of `summary.json` as `<code> <status> <file>`. */
    val diagnostics: Set<String> = emptySet(),
    /** The codes of every coverage signal that lowers the level. */
    val signals: Set<String> = emptySet(),
    /** Rule id to a text of the same `findings.csv` line (the file it was found in). */
    val findings: List<Pair<String, String>> = emptyList(),
    /** `<owner kind> <component name>: <capabilities>` lines the CBOM must hold (§5.1.2: code that is present, not used). */
    val capabilities: List<String> = emptyList(),
    /** The `CBM-…` codes besides `CBM-W003` (coverage not FULL) and `CBM-W010` (partial scan). */
    val warnings: Set<String> = emptySet(),
    /** exit 2: the stderr line starts with this code and names this check. */
    val error: Pair<String, String>? = null,
    /** Texts that must not appear in any output. */
    val absent: List<String> = emptyList(),
    /** The application the CBOM names, when the fixture is about that. */
    val packageName: String? = null,
    /** Most bytes the scan may inflate; for the bombs far below what they claim. */
    val maxInflated: Long = 64L shl 20,
)

private const val PARTIAL = 4
private const val REDUCED = "REDUCED"
private const val MINIMAL = "MINIMAL"
private const val FULL = "FULL"
private const val BASE_SPLIT = "splits/base-master.apk"

private object Keys {
    val rsa by lazy { CertBuilder.rsa() }
    val cert: ByteArray by lazy { CertBuilder.selfSigned(rsa) }
    val spki: ByteArray get() = rsa.public.encoded
    val spkiPem: String by lazy { CertBuilder.pem("PUBLIC KEY", spki) }

    fun signer(cert: ByteArray = this.cert, spki: ByteArray = this.spki, sdk: IntRange? = null, attrs: List<Pair<Int, ByteArray>> = emptyList()): ByteArray =
        SigningBlockBuilder.signer(listOf(cert), spki, listOf(SigningBlockBuilder.RSA_PKCS1_SHA256), sdk?.first, sdk?.last, attrs)

    /** [zip] with an APK Signing Block of [pairs]. */
    fun signed(zip: ZipBuilder, vararg pairs: Pair<Int, ByteArray>): ByteArray =
        SigningBlockBuilder.insert(zip.build(), SigningBlockBuilder.block(pairs.toList()))

    val v2: Pair<Int, ByteArray> by lazy { SigningBlockBuilder.V2 to SigningBlockBuilder.schemeValue(listOf(signer())) }

    /** A v3.2 block as Android 17 expects it: one ML-DSA and one classical signer of the same SDK range. */
    val v32: Pair<Int, ByteArray> by lazy {
        val pq = CertBuilder.mlDsa65()
        val pqSigner = SigningBlockBuilder.signer(listOf(CertBuilder.mlDsaSelfSigned(pq)), pq.public.encoded, listOf(SigningBlockBuilder.ML_DSA), 37, 10_000)
        SigningBlockBuilder.V32 to SigningBlockBuilder.schemeValue(listOf(pqSigner, signer(sdk = 37..10_000)))
    }
}

/**
 * The hand-made hostile fixtures of §10 #3, built at test time (A.18). [build] makes the input file; [expected] is the
 * asserted outcome of `cbomatic scan <file>` plus [options], with the default `--fail-on-coverage minimal`.
 */
enum class HostileFixture(val expected: Expected, val fileName: String = "app.apk", val options: List<String> = emptyList(), val build: () -> ByteArray) {
    /** Not hostile: proves that the expectations below come from the hostile part alone. */
    HEALTHY_APK(Expected(0, FULL), build = { BaseApp.apk().build() }),
    HEALTHY_AAB(Expected(0, FULL), "app.aab", build = { BaseApp.aab().build() }),

    // ---- zip structure -------------------------------------------------------------------------------------------

    ZIP_BOMB_RATIO(
        // 256 MiB of zeros in about 260 KB; the ratio limit stops at 200 x the compressed size.
        Expected(PARTIAL, REDUCED, setOf("LIMIT-RATIO BUDGET_EXCEEDED assets/bomb.bin"), setOf("LIMIT-HIT", "ANALYZER-FAILURE")),
        build = { BaseApp.apk().addZeros("assets/bomb.bin", mib = 256).build() },
    ),
    ZIP_BOMB_TOTAL(
        // 160 MiB in 40 entries, each under the ratio limit. One worker: the entries are read in a fixed order.
        Expected(
            PARTIAL, REDUCED,
            // Seven parts fit; the last line is the coverage check, which looks at all of them and names the first ten.
            (17..49).map { "LIMIT-INFLATED BUDGET_EXCEEDED assets/part$it.bin" }.toSet() +
                (10..19).joinToString(",", "COVERAGE-UNREAD FAILED ") { "assets/part$it.bin" },
            setOf("LIMIT-HIT", "ANALYZER-FAILURE", "COVERAGE-UNREAD"), maxInflated = 33L shl 20,
        ),
        options = listOf("--max-inflated", "32m", "--jobs", "1"),
        build = {
            val part = ZipBuilder.sparse(4 shl 20, seed = 1)
            BaseApp.apk().apply { for (i in 10..49) add("assets/part$i.bin", part) }.build()
        },
    ),
    ZIP_SLIP(
        Expected(0, REDUCED, signals = setOf("ANOMALOUS-INPUT")),
        build = {
            BaseApp.apk().apply { HostileNames.slip.forEach { add(it, Keys.spkiPem.toByteArray()) } }.build()
        },
    ),
    ENTRIES_300001(
        Expected(PARTIAL, MINIMAL, setOf("LIMIT-ENTRIES BUDGET_EXCEEDED"), setOf("SCAN-ABORTED", "LIMIT-HIT", "ANALYZER-FAILURE"), maxInflated = 0),
        build = { BaseApp.apk().fillTo(300_001).build() },
    ),
    NESTING_DEPTH_4(
        // Only the splits of an .apks are opened; deeper archives stay closed files (depth 2 of 3 is the deepest scanned).
        // C19: the list of names of assets/inner.zip shows a classes.dex, which is named and counts as code not read.
        Expected(0, REDUCED, signals = setOf("CODE-SHARE", "DEX-IN-ARCHIVE"), absent = listOf("inner.zip!/")), "app.apks",
        build = { BaseApp.apks(listOf(BASE_SPLIT), mapOf(BASE_SPLIT to BaseApp.apk().add("assets/inner.zip", ZipBuilder.nested(3, "inner.zip")).build())).build() },
    ),
    NESTING_OVER_LIMIT(
        Expected(PARTIAL, REDUCED, setOf("LIMIT-DEPTH BUDGET_EXCEEDED $BASE_SPLIT"), setOf("LIMIT-HIT", "ANALYZER-FAILURE")), "app.apks", listOf("--max-depth", "1"),
        build = { BaseApp.apks(listOf(BASE_SPLIT), mapOf(BASE_SPLIT to BaseApp.apk().build())).build() },
    ),
    SPLIT_IS_A_BOMB(
        Expected(PARTIAL, REDUCED, setOf("LIMIT-RATIO BUDGET_EXCEEDED splits/base-xhdpi.apk"), setOf("LIMIT-HIT", "ANALYZER-FAILURE")), "app.apks",
        build = {
            val bomb = ZipBuilder.minimalApk().add("res/zero.bin", ByteArray(48 shl 20), ZipBuilder.STORED).build()
            BaseApp.apks(listOf(BASE_SPLIT, "splits/base-xhdpi.apk"), mapOf(BASE_SPLIT to BaseApp.apk().build(), "splits/base-xhdpi.apk" to bomb)).build()
        },
    ),
    SPLIT_IS_CORRUPT(
        Expected(2, error = "CBM-E005" to "ZIP-INFLATE-ERROR"), "app.apks",
        build = {
            BaseApp.apks(listOf(BASE_SPLIT, "splits/base-xhdpi.apk"), mapOf(BASE_SPLIT to BaseApp.apk().build()))
                .add("splits/base-xhdpi.apk", ByteArray(500)) { rawPayload = ByteArray(200) { 0x7f } }.build()
        },
    ),
    DUPLICATE_ENTRIES(
        Expected(2, error = "CBM-E005" to "ZIP-DUPLICATE"),
        build = { BaseApp.apk().add("classes.dex", BaseApp.dexWith("Lcom/evil/Other;")).build() },
    ),
    DUPLICATE_ENTRIES_FORCED(
        Expected(0, REDUCED, signals = setOf("ANOMALOUS-INPUT"), warnings = setOf("CBM-W008")), options = listOf("--force-anomalous"),
        build = { BaseApp.apk().add("classes.dex", BaseApp.dexWith("Lcom/evil/Other;")).build() },
    ),
    NAME_MISMATCH(
        Expected(2, error = "CBM-E005" to "ZIP-NAME-MISMATCH"),
        build = { BaseApp.apk().add("assets/shown.txt", ByteArray(9)) { localName = "assets/other.txt".toByteArray() }.build() },
    ),
    JANUS(
        Expected(2, error = "CBM-E005" to "FIND-JANUS-POLYGLOT"),
        build = { BaseApp.apk().apply { preamble = BaseApp.dexWith("Lcom/evil/Janus;") }.build() },
    ),
    JANUS_FORCED(
        Expected(0, REDUCED, signals = setOf("ANOMALOUS-INPUT"), warnings = setOf("CBM-W008"), findings = listOf("FIND-JANUS-POLYGLOT" to "CRITICAL")),
        options = listOf("--force-anomalous"),
        build = { Keys.signed(BaseApp.apk().apply { preamble = BaseApp.dexWith("Lcom/evil/Janus;") }, Keys.v2) },
    ),

    // ---- code ----------------------------------------------------------------------------------------------------

    TRUNCATED_DEX(
        // The unread half is a little smaller than the read one: 50 % or more of the code bytes is REDUCED (A.15).
        Expected(PARTIAL, REDUCED, setOf("DEX-CHAIN-BROKEN FAILED classes2.dex"), setOf("ANOMALOUS-INPUT", "ANALYZER-FAILURE", "CODE-SHARE")),
        build = { BaseApp.apk().add("classes2.dex", BaseApp.dex.copyOf(BaseApp.dex.size - 200)).build() },
    ),
    DEX_CONTAINER_PAST_END(
        Expected(PARTIAL, REDUCED, setOf("DEX-CONTAINER-BAD-SECTION FAILED classes2.dex"), setOf("ANOMALOUS-INPUT", "ANALYZER-FAILURE", "CODE-SHARE")),
        build = { BaseApp.apk().add("classes2.dex", DexBuilder.containerPastEnd(BaseApp.dex)).build() },
    ),
    MULTIDEX_DECOY(
        // ART stops at the gap and never loads classes5.dex: its DES is a capability, never a finding (§5.1.2).
        Expected(
            0, REDUCED, signals = setOf("DYNAMIC-LOAD"), capabilities = listOf("DYNAMIC_LOAD_CANDIDATE classes5.dex: DES-CBC"), absent = listOf("WEAK-DES"),
        ),
        build = {
            BaseApp.apk().add("classes2.dex", DexBuilder.dex(DexBuilder.cls("Lcom/example/bank/Two;"))).add("classes3.dex", DexBuilder.dex(DexBuilder.cls("Lcom/example/bank/Three;")))
                .add("classes5.dex", BaseApp.dexWith("Lcom/evil/Decoy;")).build()
        },
    ),
    DEX_UNDER_ASSETS(
        Expected(
            0, REDUCED, signals = setOf("DYNAMIC-LOAD"), capabilities = listOf("DYNAMIC_LOAD_CANDIDATE assets/plugin.dex: DES-CBC"), absent = listOf("WEAK-DES"),
        ),
        build = { BaseApp.apk().add("assets/plugin.dex", BaseApp.dexWith("Lcom/evil/Plugin;")).build() },
    ),
    MISSING_MANIFEST_CLASSES(
        Expected(5, MINIMAL, signals = setOf("MANIFEST-CLASSES-MISSING")),
        build = { BaseApp.apk().replace("classes.dex", DexBuilder.dex(DexBuilder.cls("Lcom/packer/Stub;"))).build() },
    ),
    TRUNCATED_ELF(
        Expected(PARTIAL, REDUCED, setOf("ELF-HEADER-TRUNCATED FAILED lib/arm64-v8a/libbad.so"), setOf("ANALYZER-FAILURE")),
        build = { BaseApp.apk().add("lib/arm64-v8a/libbad.so", ElfBuilder().rodata("x").apply { truncateTo = 40 }.build()).build() },
    ),

    // ---- manifests and protobuf ------------------------------------------------------------------------------------

    TRUNCATED_PROTOBUF(
        Expected(PARTIAL, REDUCED, setOf("MANIFEST-MALFORMED FAILED base/resources.pb"), setOf("ANALYZER-FAILURE")), "app.aab",
        build = {
            val table = AabProtoBuilder.table(BaseApp.spec, AxmlBuilder.apk(BaseApp.spec).ids).toByteArray()
            BaseApp.aab().replace("base/resources.pb", PbBuilder.truncated(table)).build()
        },
    ),
    PROTOBUF_MESSAGE_BOMB(
        Expected(PARTIAL, REDUCED, setOf("LIMIT-PB-MESSAGES BUDGET_EXCEEDED base/resources.pb"), setOf("LIMIT-HIT", "ANALYZER-FAILURE")), "app.aab",
        build = { BaseApp.aab().replace("base/resources.pb", PbBuilder.messageBomb(2, 3_000_000), ZipBuilder.STORED).build() },
    ),
    TOC_MESSAGE_BOMB(
        // Read by the 512 MB parent too: 15 M empty variants would need more than its heap as objects.
        Expected(PARTIAL, REDUCED, setOf("LIMIT-PB-MESSAGES BUDGET_EXCEEDED toc.pb"), setOf("LIMIT-HIT", "ANALYZER-FAILURE")), "app.apks",
        build = { ZipBuilder().add("toc.pb", PbBuilder.messageBomb(1, 15_000_000), ZipBuilder.STORED).add(BASE_SPLIT, BaseApp.apk().build()).build() },
    ),
    ARSC_REFUSED(
        // The table claims 2^31 packages: the manifest is read without it, so the reports still name the app.
        Expected(PARTIAL, REDUCED, setOf("MANIFEST-MALFORMED FAILED resources.arsc"), setOf("ANALYZER-FAILURE"), packageName = "com.example.bank"),
        build = { BaseApp.apk().replace("resources.arsc", AxmlBuilder.apk(BaseApp.spec).arsc.copyOf().also { it[11] = 0x7f }).build() },
    ),
    AXML_POOL_BOMB(
        Expected(PARTIAL, REDUCED, setOf("LIMIT-POOL-STRINGS BUDGET_EXCEEDED AndroidManifest.xml"), setOf("LIMIT-HIT", "ANALYZER-FAILURE")),
        build = { BaseApp.apk().replace("AndroidManifest.xml", AxmlBuilder.claimPoolStrings(AxmlBuilder.apk(BaseApp.spec).manifest, 1u shl 31)).build() },
    ),

    // ---- keys and certificates -------------------------------------------------------------------------------------

    TRUNCATED_ASN1(
        Expected(0, FULL, setOf("ASN1-MALFORMED SKIPPED assets/cut.der")),
        build = { BaseApp.apk().add("assets/cut.der", Keys.cert.copyOf(Keys.cert.size / 2)).build() },
    ),
    EC_EXPLICIT_PARAMETERS(
        Expected(0, FULL, setOf("KEY-UNSUPPORTED SKIPPED assets/ec.pem")),
        build = { BaseApp.apk().add("assets/ec.pem", CertBuilder.pem("PUBLIC KEY", CertBuilder.explicitEcSpki().encoded).toByteArray()).build() },
    ),
    RSA_64K(
        Expected(0, FULL, setOf("KEY-UNSUPPORTED SKIPPED assets/huge.pem", "SIGNING-KEY-UNSUPPORTED SKIPPED APK Signing Block")),
        build = {
            val spki = CertBuilder.hugeRsaSpki()
            val cert = CertBuilder.cert(spki, "CN=Huge", Keys.rsa.private, "SHA256withRSA")
            val apk = BaseApp.apk().add("assets/huge.pem", CertBuilder.pem("PUBLIC KEY", spki.encoded).toByteArray())
            Keys.signed(apk, SigningBlockBuilder.V2 to SigningBlockBuilder.schemeValue(listOf(Keys.signer(cert, spki.encoded))))
        },
    ),
    CERT_5000_EXTENSIONS(
        Expected(0, FULL, setOf("CERT-TOO-LARGE SKIPPED assets/many.der", "CERT-TOO-MANY-EXTENSIONS SKIPPED assets/some.der")),
        build = {
            BaseApp.apk().add("assets/many.der", CertBuilder.withExtensions(Keys.rsa, 5_000)).add("assets/some.der", CertBuilder.withExtensions(Keys.rsa, 1_000)).build()
        },
    ),

    // ---- APK Signing Block -----------------------------------------------------------------------------------------

    SIGNING_BLOCK_V32(
        Expected(0, FULL, findings = listOf("HYB-APK-V32" to "APK Signing Block")),
        build = { Keys.signed(BaseApp.apk(), Keys.v2, Keys.v32) },
    ),
    SIGNING_BLOCK_V32_STRIPPED(
        Expected(0, FULL, findings = listOf("SIGN-V32-STRIPPED" to "APK Signing Block")),
        build = {
            val attrs = listOf(SigningBlockBuilder.HYBRID_MIN_SDK to SigningBlockBuilder.intValue(37))
            Keys.signed(BaseApp.apk(), Keys.v2, SigningBlockBuilder.V31 to SigningBlockBuilder.schemeValue(listOf(Keys.signer(sdk = 33..36, attrs = attrs))))
        },
    ),
    SIGNING_BLOCK_UNKNOWN(
        Expected(0, FULL, findings = listOf("UNKNOWN_SIGNING_BLOCK" to "APK Signing Block")),
        build = { Keys.signed(BaseApp.apk(), Keys.v2, 0x12345678 to ByteArray(1000)) },
    ),
    SIGNING_BLOCK_KNOWN(
        Expected(0, FULL, absent = listOf("unknown signing block")),
        build = {
            Keys.signed(BaseApp.apk(), Keys.v2, SigningBlockBuilder.VERITY_PADDING to ByteArray(4000), SigningBlockBuilder.DEPENDENCY_INFO to ByteArray(300), SigningBlockBuilder.SOURCE_STAMP_V2 to ByteArray(80))
        },
    ),

    // ---- splits ----------------------------------------------------------------------------------------------------

    APKS_MISSING_SPLIT(
        Expected(0, REDUCED, signals = setOf("SPLITS-MISSING"), warnings = setOf("CBM-W007")), "app.apks",
        build = { BaseApp.apks(listOf(BASE_SPLIT, "splits/base-arm64_v8a.apk"), mapOf(BASE_SPLIT to BaseApp.apk().build())).build() },
    ),
    SINGLE_SPLIT(
        Expected(5, MINIMAL, signals = setOf("SINGLE-SPLIT"), warnings = setOf("CBM-W004")),
        build = { BaseApp.apk(BaseApp.spec.copy(isSplitRequired = true)).build() },
    ),

    // ---- embedded keys -----------------------------------------------------------------------------------------------

    JS_PEM_ESCAPED(
        Expected(0, REDUCED, signals = setOf("CODE-SHARE"), findings = listOf("QV-RSA" to "assets/www/app.js")),
        build = { BaseApp.apk().add("assets/www/app.js", "var k = \"${Keys.spkiPem.replace("\n", "\\n")}\";\n".toByteArray()).build() },
    ),
    HERMES_BUNDLE(
        Expected(0, REDUCED, signals = setOf("CODE-SHARE", "FRAMEWORK-RN", "HERMES-NOT-READ"), findings = listOf("QV-RSA" to "assets/index.android.bundle")),
        build = { BaseApp.apk().add("assets/index.android.bundle", HbcBuilder.hbc("useState", Base64.getEncoder().encodeToString(Keys.spki), "render")).build() },
    ),
    // A bundle of bytecode version 97, far smaller than the DEX: the code share alone would leave the level FULL.
    HERMES_DAMAGED(
        Expected(0, REDUCED, signals = setOf("FRAMEWORK-RN", "HERMES-NOT-READ")),
        build = { BaseApp.apk().add("assets/index.android.bundle", HbcBuilder.hbc().copyOf(12).also { it[8] = 97 }).build() },
    ),
    // 0.6 MB that would keep about 98 million array elements: the pass gives up on it, and the rest is scanned.
    HERMES_KEPT_ARRAYS(
        Expected(5, MINIMAL, signals = setOf("CODE-SHARE", "FRAMEWORK-RN", "HERMES-MODULES-UNKNOWN"), findings = listOf("QV-RSA" to "assets/key.pem")),
        build = { BaseApp.apk().add("assets/index.android.bundle", HbcBomb.keptArrays()).add("assets/key.pem", Keys.spkiPem.toByteArray()).build() },
    ),
    // A bundle from the Hermes compiler gives no HERMES signal.
    HERMES_COMPILED(
        Expected(5, MINIMAL, signals = setOf("CODE-SHARE", "FRAMEWORK-RN"), absent = listOf("HERMES-")),
        build = { BaseApp.apk().add("assets/index.android.bundle", Files.readAllBytes(Path.of("../analyzers/src/test/resources/hbc/bin/96/crypto.hbc"))).build() },
    ),
    ELF_WITH_PEM(
        Expected(0, FULL, findings = listOf("QV-RSA" to "lib/arm64-v8a/libkeys.so")),
        build = { BaseApp.apk().add("lib/arm64-v8a/libkeys.so", ElfBuilder().rodata("hello", Keys.spkiPem).build()).build() },
    ),
}

/** Zip-slip entry names: parent folders, absolute paths and drive letters, with both separators. */
object HostileNames {
    const val MARKER = "cbomatic-slip"
    val slip: List<String> = listOf(
        "../$MARKER-1.pem", "../../../../$MARKER-2.pem", "assets/../../$MARKER-3.pem", "/$MARKER-4.pem", "C:\\$MARKER-5.pem", "..\\..\\$MARKER-6.pem",
        "assets/$MARKER-7.pem:stream", "assets/CON", "assets/${"x".repeat(5_000)}",
    )
}

/** Many distinct key assets: [files] PEM bundles of [perFile] RSA keys each (the A.5 limit is 1 000 objects per entry). */
fun keyFlood(files: Int, perFile: Int): ByteArray = BaseApp.apk().apply {
    repeat(files) { f ->
        val pem = CertBuilder.rsaSpkis(perFile, seed = f + 1L).joinToString("") { CertBuilder.pem("PUBLIC KEY", it) }
        add("assets/keys$f.pem", pem.toByteArray(), ZipBuilder.STORED)
    }
}.build()

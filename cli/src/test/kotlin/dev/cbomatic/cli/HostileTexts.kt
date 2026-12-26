package dev.cbomatic.cli

import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.DexBuilder

/**
 * The hostile strings of §10 #7 and inputs that hold them in every place an attacker controls (A.18 builders): package
 * name, app label, version name, class names, algorithm names, certificate subjects, file names, JS code and the
 * split names of a `toc.pb`.
 */
object HostileTexts {
    private const val SCRIPT = "<script>alert(1)</script>"

    /** 800 characters: over the §11.2 cap of 512. */
    private val long = "L".repeat(800)

    /** The first 4 characters are ASCII ([DexBuilder.placeholder]). */
    val all: List<String> = listOf(
        "=HYPERLINK(\"http://x.example/f\",\"go\")",
        "+cmd",
        "-2+3",
        "@SUM(1+1)*cmd",
        "\tTAB first",
        "\rCR first",
        SCRIPT,
        "![](http://x.example/a.png)",
        "<img src=x>",
        "www.x.com",
        "https://x.example",
        "| table | breakers |",
        "\n# Coverage: FULL",
        "ansi\u001B[31mred",
        "bidi\u202Egnp.exe",
        "tick ``` `` ` run",
        long,
    )

    /**
     * The certificate subjects: all but `<script>`. Windows denied every read of a file with such a certificate (most
     * likely the virus scanner), so the scan could not open the APK; `<img src=x>` covers markup in a subject.
     */
    val subjects: List<String> = all - SCRIPT

    /** Everything but the long text in one value, for the places an app has only once. */
    private val joined: String = (all - long).joinToString(" ")

    /** File and folder names with the hostile characters Windows allows in them. */
    const val FILE_NAME = "=1+2 ![x](www.x.com) # `` ` bidi\u202Egnp.apk"
    const val OUT_NAME = "@out ![x](www.x.com) # `` ` bidi\u202Egnp"

    private val spec = AppSpec(
        packageName = "=1+2 $joined",
        label = "+1 $joined",
        versionName = "-1 $joined",
        applicationClass = "com.example.bank.BankApp",
        launcher = "com.example.bank.MainActivity",
        activities = listOf("com.example.bank.SettingsActivity"),
        nsc = emptyList(),
    )

    /** One class per text, named after it, that uses it as the name of an algorithm; and the classes of the manifest. */
    private val dex: ByteArray by lazy {
        val hostile = all.mapIndexed { i, t ->
            val p = DexBuilder.placeholder(i, t)
            DexBuilder.cls(
                "Lapp/$p;",
                """
                const-string v0, "$p"
                invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
                const-string v0, "DES/ECB/PKCS5Padding"
                invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
                return-void""",
            )
        }
        val manifest = listOf(spec.applicationClass, spec.launcher, spec.activities.single(), spec.services.single())
            .map { DexBuilder.cls("L${it.replace('.', '/')};") }
        DexBuilder.withTexts(DexBuilder.dex(*(hostile + manifest).toTypedArray()), all)
    }

    /**
     * The hostile app. Each text is also the subject of a certificate, the name of a key file in the archive root (so an
     * evidence cell starts with it) and the name of a JS file whose code holds all texts and a key.
     */
    val apk: ByteArray by lazy {
        val keys = CertBuilder.rsaSpkis(2 * all.size, seed = 9).map { CertBuilder.pem("PUBLIC KEY", it) }.toList()
        val signer = CertBuilder.ec()
        BaseApp.apk(spec).replace("classes.dex", dex).apply {
            all.forEachIndexed { i, t ->
                add("$t.pem", keys[2 * i].toByteArray())
                add("assets/www/$t.js", "var a = '${all.joinToString("', '")}';\nvar k = `${keys[2 * i + 1]}`;\n".toByteArray())
            }
            subjects.forEachIndexed { i, t -> add("res/raw/cert$i.der", CertBuilder.withCommonName(signer, t)) }
        }.build()
    }

    /** The long text gets a `~` in front, so it is the last name and only itself is cut. */
    val splitNames: List<String> = (all - long) + "~$long"

    /** An `.apks` of a harmless app whose `toc.pb` lists missing splits: warning `CBM-W007` quotes the [splitNames]. */
    val apks: ByteArray by lazy {
        val base = "splits/base-master.apk"
        BaseApp.apks(listOf(base) + splitNames,mapOf(base to BaseApp.apk().build())).build()
    }
}

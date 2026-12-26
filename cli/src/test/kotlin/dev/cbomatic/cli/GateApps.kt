package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import java.util.Base64
import java.util.Random

/**
 * Inputs with a known coverage level and known rule hits for the exit-code and coverage tests (T10), built from
 * [BaseApp]. [PACKER] and [STRENC] are small versions of `zoo-packer.apk` and `zoo-strenc-r8.apk` (§10 #4 a and b);
 * `ProtectedZooTest` checks the real ones.
 */
enum class GateApp(val fileName: String, val build: () -> ByteArray) {
    /** FULL coverage, INFO and LOW hits only. */
    FULL("full.apk", { BaseApp.apk().build() }),

    /** FULL coverage; `KeyPairGenerator` RSA with 1024 bits gives `WEAK-RSA-LT2048`, HIGH. */
    HIGH("high.apk", { BaseApp.apk().add("classes2.dex", weakRsa).build() }),

    /** MINIMAL: the manifest classes are missing and a stub loads an encrypted DEX file from `assets/`. */
    PACKER("packer.apk", { BaseApp.apk().replace("classes.dex", packerStub).add("assets/classes2.enc", random(256 shl 10), ZipBuilder.STORED).build() }),

    /** REDUCED: one static decryptor with 250 call sites, and high-entropy strings; every manifest class is there. */
    STRENC("strenc.apk", { BaseApp.apk().add("classes2.dex", encryptedStrings).build() }),

    /** [STRENC] with the HIGH hit of [HIGH]. */
    STRENC_HIGH("strenc-high.apk", { BaseApp.apk().add("classes2.dex", encryptedStrings).add("classes3.dex", weakRsa).build() }),

    /** Partial scan, REDUCED: `classes2.dex` is cut off. */
    PARTIAL("partial.apk", { BaseApp.apk().add("classes2.dex", cutDex).build() }),

    /** [PARTIAL] with the HIGH hit of [HIGH]. */
    PARTIAL_HIGH("partial-high.apk", { BaseApp.apk().add("classes2.dex", weakRsa).add("classes3.dex", cutDex).build() }),

    /** A scan that takes many times longer than one second on any machine: 20 000 different public keys. */
    SLOW("slow.apk", { keyFlood(files = 20, perFile = 1_000) }),

    AAR("sdk.aar", { ZipBuilder().add("AndroidManifest.xml", "<manifest package=\"com.paykit\"/>".toByteArray()).add("classes.jar", ByteArray(64)).build() }),
    JAR("sdk.jar", { ZipBuilder().add("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n".toByteArray()).add("com/paykit/Sdk.class", ByteArray(64)).build() }),
}

private val cutDex: ByteArray by lazy { BaseApp.dex.copyOf(BaseApp.dex.size - 200) }

private val weakRsa: ByteArray by lazy {
    DexBuilder.dex(
        DexBuilder.cls(
            "Lcom/example/bank/OldKeys;",
            """
            const-string v0, "RSA"
            invoke-static {v0}, Ljava/security/KeyPairGenerator;->getInstance(Ljava/lang/String;)Ljava/security/KeyPairGenerator;
            move-result-object v0
            const/16 v1, 0x400
            invoke-virtual {v0, v1}, Ljava/security/KeyPairGenerator;->initialize(I)V
            return-void
            """,
        ),
    )
}

private val packerStub: ByteArray by lazy {
    DexBuilder.dex(
        DexBuilder.cls(
            "Lcom/packer/StubApp;",
            """
            new-instance v0, Ldalvik/system/InMemoryDexClassLoader;
            const/4 v1, 0x0
            invoke-direct {v0, v1, v1}, Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V
            return-void
            """,
        ),
    )
}

/** The shape a string-encryption plugin leaves: every constant goes through one static `(String)String` method. */
private val encryptedStrings: ByteArray by lazy {
    val calls = (1..DECRYPTOR_SITES).joinToString("\n") { i ->
        val text = Base64.getEncoder().encodeToString(ByteArray(30).also { Random(i.toLong()).nextBytes(it) })
        "const-string v0, \"$text\"\ninvoke-static {v0}, Lcom/example/bank/a;->a(Ljava/lang/String;)Ljava/lang/String;"
    }
    DexBuilder.dex(
        """
        .class public Lcom/example/bank/a;
        .super Ljava/lang/Object;
        .method public static a(Ljava/lang/String;)Ljava/lang/String;
            .registers 1
            return-object p0
        .end method
        """,
        DexBuilder.cls("Lcom/example/bank/b;", "$calls\nreturn-void"),
    )
}

/** Above the 200 call sites of `OBF-DECRYPTOR` (A.15). */
private const val DECRYPTOR_SITES = 250

private fun random(size: Int): ByteArray = ByteArray(size).also { Random(1).nextBytes(it) }

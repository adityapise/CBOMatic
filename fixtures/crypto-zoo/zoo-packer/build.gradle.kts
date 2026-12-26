// zoo-packer (DESIGN A.11, §10 #4 b): a minimal packer. The real app (the zoo-java debug DEX) is an encrypted file in
// assets/; classes.dex holds only the stub that decrypts and loads it. Expected coverage: MINIMAL.
import java.util.zip.ZipFile
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

plugins { alias(libs.plugins.android.application) }

android {
    namespace = "zoo.stub"
    defaultConfig {
        applicationId = "dev.droidcbom.zoo.packer"
        minSdk = 29 // AppComponentFactory.instantiateClassLoader
    }
}

/** Encrypts the largest DEX file of [apk] with the key and IV of StubFactory. */
abstract class PackDex : DefaultTask() {
    @get:InputFile
    abstract val apk: RegularFileProperty

    @get:OutputDirectory
    abstract val out: DirectoryProperty

    @TaskAction
    fun pack() {
        val dex = ZipFile(apk.get().asFile).use { z ->
            val entry = z.entries().asSequence().filter { it.name.endsWith(".dex") }.maxBy { it.size }
            z.getInputStream(entry).readBytes()
        }
        // DESIGN A.15 HIGH-ENTROPY-ASSET looks only at files above 64 KiB.
        require(dex.size > 64 * 1024) { "the packed DEX file has only ${dex.size} bytes" }
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec("droidcbom-packer".toByteArray(), "AES"), IvParameterSpec(ByteArray(16)))
        out.file("classes2.dex.enc").get().asFile.writeBytes(cipher.doFinal(dex))
    }
}

val packDex = tasks.register<PackDex>("packDex") {
    dependsOn(":zoo-java:assembleDebug")
    apk.set(rootProject.layout.projectDirectory.file("zoo-java/build/outputs/apk/debug/zoo-java-debug.apk"))
}
androidComponents { onVariants { v -> v.sources.assets?.addGeneratedSourceDirectory(packDex, PackDex::out) } }

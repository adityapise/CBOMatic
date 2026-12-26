// zoo-strenc (DESIGN A.11, §10 #4 a): the zoo-java cases with R8 -repackageclasses -allowaccessmodification and string
// encryption by the StringFog Gradle plugin (Apache-2.0; Appendix I #31). Expected coverage: REDUCED.
import com.github.megatronking.stringfog.IKeyGenerator
import com.github.megatronking.stringfog.plugin.StringFogExtension
import com.github.megatronking.stringfog.plugin.StringFogMode
import java.security.MessageDigest

buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        // Only this module sees the plugin. The AGP and Kotlin versions it asks for stay out: the root build has both.
        classpath(libs.stringfog.plugin) {
            exclude(group = "com.android.tools.build")
            exclude(group = "org.jetbrains.kotlin")
        }
        classpath(libs.stringfog.xor)
    }
}

plugins { alias(libs.plugins.android.application) }
apply(plugin = "stringfog")

android {
    namespace = "zoo"
    defaultConfig { applicationId = "dev.droidcbom.zoo.strenc" }
    buildTypes.getByName("release") { proguardFile("proguard-rules.pro") }
    sourceSets.getByName("main") {
        java.srcDir("../zoo-java/src/main/java")
        manifest.srcFile("../zoo-java/src/main/AndroidManifest.xml")
    }
}

/** An 8-byte key per string, as StringFog's RandomKeyGenerator makes, but derived from the string: same bytes every build. */
class TextKeyGenerator : IKeyGenerator {
    override fun generate(text: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(text.toByteArray()).copyOf(8)
}

configure<StringFogExtension> {
    implementation = "com.github.megatronking.stringfog.xor.StringFogImpl"
    packageName = "zoo"
    enable = true
    fogPackages = arrayOf("zoo", "okhttp3")
    kg = TextKeyGenerator()
    mode = StringFogMode.base64
}

dependencies { implementation(libs.stringfog.xor) }

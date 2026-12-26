package dev.cbomatic.cli

import java.nio.file.Path
import java.security.MessageDigest
import kotlin.io.path.exists
import kotlin.io.path.inputStream

/** Paths and helpers for the prebuilt fixtures under `fixtures/` (DESIGN A.11). Test code only. */
internal object ZooFixtures {
    val repoRoot: Path = Path.of("").toAbsolutePath().let { if (it.resolve("settings.gradle.kts").exists()) it else it.parent }
    val fixtures: Path = repoRoot.resolve("fixtures")
    val bin: Path = fixtures.resolve("bin")
    val lock: Path = fixtures.resolve("fixtures.lock")
    val expected: Path = fixtures.resolve("expected")
    val cases: Path = fixtures.resolve("crypto-zoo").resolve("CASES.md")

    /** A.11 size budget: each file <= 6 MB; bin/ <= 40 MB, of which the Flutter fixture alone may use 10 MB. */
    const val MAX_FILE_BYTES: Long = 6L * 1024 * 1024
    const val MAX_BIN_BYTES: Long = 40L * 1024 * 1024
    const val FLUTTER_RESERVE_BYTES: Long = 10L * 1024 * 1024
    const val FLUTTER_APK: String = "zoo-flutter.apk"

    const val REGENERATE: String = "run fixtures/regenerate.sh"

    fun sha256(file: Path): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}

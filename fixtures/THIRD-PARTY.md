# Third-party code inside the fixture binaries

Mostly the demo bank app (`cbomatic-demo-bank/`, artefacts `bin/demo-bank-r8*.{aab,apk}`) bundles third-party
libraries (A.11). In the crypto zoo, `zoo-kotlin` has the Kotlin standard library and `zoo-strenc` has the small
StringFog runtime; the other modules have no dependencies. Versions are pinned in each build's `gradle/libs.versions.toml`.

| Library | Version | In | Licence | Source |
|---|---|---|---|---|
| Kotlin standard library (`org.jetbrains.kotlin:kotlin-stdlib`) | 2.5.0 | zoo-kotlin, demo bank | Apache-2.0 | Maven Central |
| OkHttp (`com.squareup.okhttp3:okhttp`) | 4.12.0 | demo bank | Apache-2.0 | Maven Central |
| Okio (`com.squareup.okio:okio`, via OkHttp) | 3.6.0 | demo bank | Apache-2.0 | Maven Central |
| Kotlin stdlib-jdk7 / -jdk8 (via OkHttp) | 1.9.10 | demo bank | Apache-2.0 | Maven Central |
| AndroidX Annotation (`androidx.annotation:annotation`, via androidx.sqlite) | 1.9.1 | demo bank | Apache-2.0 | Google Maven |
| Retrofit (`com.squareup.retrofit2:retrofit`) | 3.0.0 | demo bank | Apache-2.0 | Maven Central |
| SQLCipher for Android (`net.zetetic:sqlcipher-android`) incl. `libsqlcipher.so` (arm64-v8a only) | 4.22.0 | demo bank | BSD-3-Clause-style SQLCipher Community Edition licence (https://www.zetetic.net/sqlcipher/license/) | Maven Central |
| AndroidX SQLite (`androidx.sqlite:sqlite`, required by SQLCipher) | 2.7.0 | demo bank | Apache-2.0 | Google Maven |
| StringFog runtime (`com.github.megatronking.stringfog:xor` and `:interface`) | 5.0.0 | zoo-strenc | Apache-2.0 | Maven Central |
| Flutter engine and framework (`libflutter.so`, Dart code compiled into `libapp.so`, Java embedding in `classes.dex`) | 3.50.4 stable | zoo-flutter | BSD-3-Clause (https://github.com/flutter/flutter/blob/master/LICENSE) | Flutter SDK, built by hand (`zoo-flutter/README.md`) |
| AndroidX libraries pulled in by the Flutter embedding (lifecycle, startup, profileinstaller, window and their dependencies) | as resolved by Flutter 3.50.4 | zoo-flutter | Apache-2.0 | Google Maven |

Build tools used but not shipped in the artefacts: Android Gradle Plugin 9.5.3 and R8 (Apache-2.0), bundletool 1.18.3
(Apache-2.0, makes the universal APK), StringFog Gradle plugin 5.2.0 (Apache-2.0, zoo-strenc only). The StringFog
licence was read from the POM files on Maven Central; the jars hold no LICENSE file.

The zoo's `zoo/shade/bc/*` classes are a 3-class stub written for case 048 and the `okhttp3/internal/cache/ZooCacheKey`
class is written for case 024: neither is Bouncy Castle or OkHttp code. The pin in the demo bank is the SPKI SHA-256
of the public root "Amazon Root CA 3" (taken from the JDK 21 `cacerts` copy); no Amazon code or certificate is shipped.

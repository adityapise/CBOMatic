# Prebuilt test fixtures (DESIGN A.11, §10 #1, #2)

Checked-in Android apps with a machine-readable ground truth. The main build and main CI never build them and need
no Android SDK; they only read `bin/`, `fixtures.lock` and `expected/`.

| Path | What |
|---|---|
| `crypto-zoo/` | Separate Gradle build (own wrapper and catalog). `zoo-java` (cases `jv001`…), `zoo-kotlin` (cases `kt001`…, Kotlin stdlib only), `zoo-kotlin-dup` (case kt053, debug build only), `zoo_feature` (dynamic feature of the zoo AAB, case kt054). `zoo-strenc` (string encryption, REDUCED), `zoo-packer` (packer stub, MINIMAL) and `zoo-media` (20 MiB of media, FULL) have their own README. No AndroidX, no keep rules. `CASES.md` lists every case and its unique asset identity. |
| `cbomatic-demo-bank/` | Separate Gradle build: the §10 #2 demo bank app (R8 AAB + bundletool universal APK + installed split set `bin/demo-bank-installed/`: `build-apks --mode default`, `extract-apks` for `device-spec.json`, pieces renamed `base.apk` / `split_config.<x>.apk` as `adb pull` gives them; FIX05). Not a real bank; every key and certificate is a test value. |
| `ios/` | `CryptoProbe`: unsigned iOS test app with known cryptography calls (`ANSWERS.md`) and what a static reader finds in three builds (`RESULTS.md`). Built on a Mac with `build.sh`; not part of the Gradle build. |
| `keys/` | Test-only signing keys, password `zoo-test-only` (see `keys/README.md`). |
| `bin/` | The artefacts. Git stores them directly (`.gitattributes`: `fixtures/bin/** binary`). |
| `expected/<artefact>.expected.yaml` | Ground truth per artefact (A.11 format). |
| `fixtures.lock` | Build pins and `<sha256>  <size>  <path>` of every file in `bin/`; checked by `FixturesLockTest`. |
| `THIRD-PARTY.md` | Libraries inside the demo bank app and their licences. |

## Old product name inside the fixtures

CBOMatic was called droidcbom until December 2026. The apps in `bin/` were built before the rename and are test inputs,
so they were not rebuilt. Their package names (`dev.droidcbom.zoo*`, `dev.droidcbom.demobank`), the names in their test
certificates (`CN=droidcbom zoo release test key`, …) and the matching sources, keys and `expected/` files keep the old
name on purpose.

## Zoo ground truth: the 1665 differences of T05b by cause (FIX04, 23 Dec 2026)

On 22 Dec 2026 `./gradlew :cli:zooTest` showed 1665 differences between the seven T01 expected files and the scans.
Rule (owner, 23 Dec 2026): (a) a scanner miss inside v0.1 scope is fixed in the scanner with a unit test; (b) a miss
that DESIGN puts beyond v0.1 becomes a `knownMisses` entry naming the DESIGN section, and the ground-truth entry stays;
(c) an expectation that is wrong is corrected, with the reason in the file. No expectation was lowered only to pass.

The (a) fixes removed 265 differences: the T01 files checked against the FIX04 scanner show 1400. The fixes act
together, so the 265 are not split per fix. The 1400 were counted per cause with the FIX04 scanner.

| Cause | Rows | Decision |
|---|---:|---|
| **(a) fixed in the scanner**, each with a unit test: the demo bank's hard-coded AES key was lost under R8 (`getClass()` null check, `kotlin.text.Charsets`) and is now found; Tink's type-URL string made `zoo.cases` a Tink subtree, so the debug owners were LIBRARY (§5.8: a marker string names the component, not a code subtree); `PBEWithMD5AndDES` had no `WEAK-DES`; OkHttp's `Conscrypt.newProvider()` call made the TLS stack `bundled-conscrypt-unknown` (now: Conscrypt classes or library must be present); the demo bank's pin was paired with the file name `demo.db` as host; `new SecureRandom(seed)` had no algorithm and missed `RNG-OK`; AGP-shortened resource files (`res/Eu.der`) were not scanned as material; MANIFEST-CLASSES-MISSING made a leftover feature activity MINIMAL (A.15, 23 Dec) | 265 | (a) |
| Key size of every Cipher case comes from the helper `Zoo.rnd(n)`: helper return values are v0.2 (§5.1.2 rows 4-5) and only AES keys made in the same method give a size (§5.1.2), so `AES-128-GCM` is reported as `AES-GCM`. Includes the mode-only assets (45 rows) and Kotlin case 005, whose mode goes through `String.trim()` (not in §5.1.2 row 1) | 821 | (b) known miss; `<case>-v01` entry asserts what v0.1 reports |
| Quantum status assumed from an engine default; it comes only from QV-/PQC-/HYB-/-OK rules (§7.1, §7.3), so SHA-1, MD5, SHA-224, PBKDF2, PBE, Blowfish, 3DES and SECRET_KEY are UNKNOWN | 114 | (c) |
| R8 build: case code sits in the obfuscated classes `d`/`e` (`i`/`j`), owner UNATTRIBUTED (§5.8), also for the FIND-KEYSTORE-CONST-PW component note | 103 | (c) |
| `RBI-CYB-140` listed in `rules`; it is an annotation without its own hit (A.4) | 96 | (c) |
| R8 build: the getter, wrapper, enum and instance field of cases 041-044 are inlined, so the asset is found; the `<runtime>` entries and known misses were wrong for R8 (A.11 rule) | 81 | (c) |
| Demo bank KEY entries used `source` (not a KEY field) instead of `location`, and the curve spelling `nist/P-256` instead of `P-256` (Appendix C) | 32 | (c) |
| KEY_TEMPLATE spelling: `algorithm` is the related KeyGenerator asset (`AES-256`, mode in `blockModes`), `keySizeSource` is `observed`/`default`, `purposes` upper case (Appendix C) | 26 | (c) |
| Fields that are not in the Appendix C model: Component `detectedBy`, PIN `appliesToStack`, PROTOCOL `source`, ComponentNote `symbol` | 22 | (b) known miss naming the model gap |
| Algorithm assets named by `SecretKeySpec(key, "AES")` etc. (§5.1.4 SecretKeySpec row) | 20 | (c) `allowExtraAssets` |
| Key and signature algorithms of the certificate file `assets/certs/ca.pem` and of `pub.der`, and the `X.509` type of CertificateFactory | 25 | (c) `allowExtraAssets` |
| Demo bank: signer, certificate and pin-file key and algorithm assets, its AES-ECB `-v01` asset | 14 | (c) `allowExtraAssets` / new entry |
| Case 051: both pins are in one method without a host, so they form one pin set of 2 (§5.3) and get no PIN-NO-BACKUP | 10 | (c) |
| `setEnabledProtocols` on a socket is its own TLS asset (the socket is not linked to the SSLContext in v0.1) | 9 | (c) new entry |
| R8 build: the never-used anonymous TrustManager (045) and HostnameVerifier (047) are removed by R8 (the DEX has no `checkServerTrusted`) | 6 | (c) `absent` entries |
| R8 build: `setIsStrongBoxBacked(true)` is outlined into a helper; helper arguments are v0.2 (§5.1.2 rows 4-5) | 5 | (b) |
| Synthetic classes (`$1`, lambdas): the finding moves to the owning method (§5.1.2 synthetic code) | 4 | (c) |
| Demo bank under R8: the pinner host is dropped (inlined `CertificatePinner.Builder.add`) | 2 | (b) |
| Demo bank: no `CertificatePinner.Builder` call survives R8, so the pinned Amazon certificate is MEDIUM confidence | 2 | (c) |
| Demo bank: SQLCipher version has no v0.1 version source (§5.8) | 2 | (b) |
| Demo bank: OkHttp and Retrofit are renamed by R8, so their components cannot be named (§5.8) | 4 | (b) |
| Coverage: zoo-kotlin-debug FULL and zoo-kotlin-r8.apk REDUCED; the missing FeatureActivity is a note since the A.15 change of 23 Dec 2026 | 2 | (c) |
| **Total (1400 + 265)** | **1665** | |

The demo bank's hard-coded AES key is found (case `bank-hardcoded-key`, FIND-HARDCODED-KEY HIGH, in both the AAB and the universal APK). After FIX04 all eleven artefacts pass.
`zoo-strenc-r8.apk` (T05b) got two new entries from the (a) fixes (`<platform-default>` RNG, RSA-4096 key in
`res/Eu.der`); its StringFog decryptor has 187 call sites, below `obf-decryptor-min-sites` 200, so OBF-DECRYPTOR stays
off there (see its expected file).

## Pins (spikes/results/M0-09)

AGP 9.5.3 (R8 full mode is the default since AGP 8.0, M0-09 F6), Kotlin 2.5.0 (AGP built-in Kotlin), compileSdk and
targetSdk 36, minSdk 24, build-tools 36.0.0, JDK 21, Gradle 9.9.4 wrapper. `SOURCE_DATE_EPOCH=1767225600`.

## Regenerating

```bash
bash fixtures/regenerate.sh          # Git Bash on Windows, bash on Linux
./gradlew :cli:test --tests "*FixturesLock*" --tests "*CasesUnique*"
```

Needs `ANDROID_HOME` (build-tools 36.0.0, platform android-36), JDK 21, and network access on the first run
(Google Maven, Maven Central). The script builds both Gradle builds from clean, copies the artefacts to `bin/`, checks
that kt053 sits outside `classes.dex`, that the AAB carries `zoo_feature` and that zoo-strenc has no plain strings,
checks the size budget (each file ≤ 6 MB, `bin/` ≤ 40 MB with 10 MB kept for Flutter, which alone may exceed 6 MB), writes `fixtures.lock` and rewrites the `sha256:` line of each expected
file. `fixturesCommit` in the lock is the git tree hash of the fixture sources (`fixtures/` without `bin/`, `expected/`
and `fixtures.lock`), computed through a throwaway index; it equals the `fixtures/` tree of a commit that holds them.

Two runs on the same machine give byte-identical zoo and demo bank artefacts (checked 2026-12-18). The exception is
`zoo-media.apk`, whose dependency-info block is encrypted with a random key. The owner refreshes `bin/` by hand
when an AGP or Kotlin upgrade changes the bytecode shape; the weekly CI job (`bash fixtures/regenerate.sh --out
fixtures/build/out`) only rebuilds and runs the zoo test against the fresh output, and never commits.

`zoo-flutter.apk` is built by hand; the recipe is in `zoo-flutter/README.md`. The file is not in `bin/` yet.

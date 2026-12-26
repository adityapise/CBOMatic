# M0-02: Do ARSCLib 1.4.0 and generated Kotlin-lite protobuf classes read a real APK, AAB and .apks?
Date: 2026-12-16   Agent session: M0-02   Appendix G items: E3

## Answer (one paragraph, yes/no first)

**Yes on (a) and (b). On (c), one fact differs from the design.**

**(a) and (b): both front ends read every input.**
- ARSCLib 1.4.0 reads the manifest, `resources.arsc` and the network security config (NSC) XML from APKs.
- The Kotlin-lite classes generated from vendored protos read the AAB (`base/manifest/AndroidManifest.xml`, `base/resources.pb`, the NSC XML, `BundleConfig.pb`) and the `.apks` (`toc.pb`).
- The facts from APK, AAB and `.apks` base split are equal: package, versionCode, versionName, minSdk, targetSdk, debuggable, usesCleartextTraffic, Application class, and the NSC with both resource configurations and the same content.

**(c): the design asked for aapt2 protos from an AOSP tag that matches the pinned build tools. No public AOSP ref matches `aapt2-proto` 9.5.3.**
- The 9.5.3 protos are **newer than AOSP `main`**. They add `sdk_version_minor`, `uses_readwrite_feature_flags`, `readwrite_flag_config_value`, `flag_negated` and `flag_name`.
- Every difference is an added field. Protobuf skips unknown fields, so an older copy still reads new files. The older copy just doesn't see those fields, and CBOMatic needs none of them.
- I vendored the protos **from the `aapt2-proto` 9.5.3 jar**. It is Apache-2.0 (POM), the AOSP headers are kept, and it matches AGP 9.5.3 exactly. Open point 1 asks you to confirm this source.

**Licence headers:** the bundletool protos have **no licence headers**. The repository's LICENSE file is Apache-2.0. Open point 2 covers this.

## Method (commands run, inputs used with SHA-256, versions)

Versions:
- Gradle 9.9.4
- Kotlin plugin 2.5.0, JDK 21.0.7
- `com.google.protobuf` Gradle plugin 0.10.1 (latest on the Plugin Portal, 16 Dec 2026)
- `protoc` and `protobuf-kotlin-lite` 4.37.0 (latest 4.37.x on Central)
- `io.github.reandroid:ARSCLib` 1.4.0
- bundletool 1.18.3 (Google Maven; spike only, used to make the `.apks`)
- AGP 9.5.3 for the test app; SDK build-tools 36.0.0 `aapt2.exe`

Spike: `spikes/e3-manifest/`, a standalone build.
- Protos are generated with the `java` and `kotlin` builtins, both `option("lite")` (A.13).
- Every parse goes through `CodedInputStream` with `setRecursionLimit(64)` and `setSizeLimit(entry size)`.
- The APK side hands raw entry bytes to `AndroidManifestBlock.load(InputStream)`, `TableBlock.load(InputStream)` and `ResXmlDocument.readBytes(InputStream)`. It never uses ARSCLib's own zip code, which matches the design's own zip reader.
- The NSC reference is resolved through the resource table:
  - APK: `TableBlock.resolveReference(id)`;
  - AAB: package id → type id → entry id in `resources.pb`, then `ConfigValue.value.item.file.path`.

Inputs. The prompt asks for "my own builds". You have no Android app of your own, so I built a test app in `spikes/e3-manifest/testapp/`:
- AGP 9.5.3, R8 on, signed with the throwaway key `spike-test-only.p12` (EC P-256, test only);
- an `Application` class, a launcher activity, `usesCleartextTraffic="false"`;
- `@xml/network_security_config` in two configurations:
  - default: no cleartext, a pin-set with expiry, debug-overrides with user CAs;
  - `xml-v24`: cleartext permitted.

The `.apks` was made with `bundletool build-apks` from the AAB. The real-world APK is Aegis 3.4.3 from F-Droid (M0-01). Run with `./gradlew -p spikes/e3-manifest run`.

| Input | SHA-256 |
|---|---|
| testapp `app-release.apk` (minSdk 23) | `be1d6055bd02ce5188f484cc22829904843619779e38cf60199d5637a569d81d` |
| testapp `app-release.aab` (minSdk 23) | `e336cead6ee63528012afe1b60fc4d958d7430a7fd385bce46211c9952422245` |
| testapp `app-release.apks` (minSdk 23) | `175e3632b56a393cbbd0572336ef511706943aa3d0cbf2201c475a4693cda2d2` |
| first build, minSdk 24: `app-release.apk` / `.aab` / `.apks` | `1130f51d…d480` / `43eb5e4a…d59a` / `d89077db…49b5` |
| `com.beemdevelopment.aegis_82.apk` | `0eecec45de0da3ff1358004b51e2960d9178551643a6ed44f6496ea9ec999c19` |

The testapp builds are not byte-reproducible across machines (signing time, R8 run). Re-running the build gives new hashes; the facts stay the same.

## Evidence (output excerpts; primary-source links with file path + line + commit/tag)

Run on the minSdk 23 build (NSC XML shortened where it repeats):
```
[app-release.apk] package=dev.droidcbom.e3app versionCode=1234 versionName=1.2.3-e3 minSdk=23 targetSdk=36 debuggable=false usesCleartextTraffic=false
[app-release.apk] applicationClass=dev.droidcbom.e3app.E3Application
[app-release.apk] networkSecurityConfig=0x7f020000 (default)->res/8G.xml -v24->res/B5.xml
[app-release.apk] NSC [(default)]:  <base-config cleartextTrafficPermitted="false" /> … <pin-set expiration="2027-03-15"> 2 pins … <debug-overrides> user certificates
[app-release.apk] NSC [-v24]:       <base-config cleartextTrafficPermitted="true" />
[app-release.aab] BundleConfig.pb: bundletool.version=1.18.3
[app-release.aab] modules: [base]
[app-release.aab] package=dev.droidcbom.e3app versionCode=1234 … (same scalars)
[app-release.aab] networkSecurityConfig=0x7f020000 (default)->res/xml/network_security_config.xml v24->res/xml-v24/network_security_config.xml
[app-release.aab] NSC [(default)] / NSC [v24]: same elements, attributes, pins and text as the APK
[app-release.apks] toc.pb: bundletool.version=1.18.3, variants=3
[app-release.apks] toc.pb apk paths (3): [splits/base-master.apk, splits/base-master_2.apk, splits/base-master_3.apk]
[app-release.apks] paths missing from archive: []
[app-release.apks!splits/base-master.apk] … (same scalars and both NSC configurations)
[com.beemdevelopment.aegis_82.apk] package=com.beemdevelopment.aegis versionCode=82 versionName=3.4.3 minSdk=23 targetSdk=36 debuggable=false usesCleartextTraffic=null
[com.beemdevelopment.aegis_82.apk] applicationClass=com.beemdevelopment.aegis.AegisApplication
[com.beemdevelopment.aegis_82.apk] networkSecurityConfig=null
COMPARE apk vs aab (scalars): EQUAL
COMPARE apk vs aab NSC configs: apk=[(default), -v24] aab=[(default), v24]
COMPARE apk vs .apks base-master (scalars): EQUAL
```

Observed facts that matter for the design:
1. **Build tools prune resource configurations by minSdk.** With minSdk 24, the build dropped the unqualified NSC and kept only the `xml-v24` file as the single, default configuration. That file permits cleartext, although the source's default file does not. The binary shows what devices really get; the source would mislead. This also supports scanning the binary, not the source.
2. **With minSdk 23, the v24 configuration is the one almost every device uses**, and it is the *weaker* one (cleartext on). Appendix A.19 puts non-default configurations into a single INFO line ("other qualifiers: v24"), so this weaker configuration would be hidden. See Impact 2.
3. **Paths:** in the R8/AGP release APK, resource paths are shortened (`res/8G.xml`, `res/B5.xml`). In the AAB and the bundletool splits they keep their names. The design must always resolve through the resource table, never by path. It already says so; this confirms it.
4. **Qualifier strings:** ARSCLib returns `-v24` (leading dash). The protobuf `Configuration` has typed fields, which I printed as `v24`. One normaliser must produce the same string for both front ends.
5. **toc.pb:** the `.apks` contained 3 variants with one base-master split each (`base-master.apk`, `_2`, `_3`: per-SDK variants). Appendix A.19 rule "scan `splits/*.apk`" would scan all three, which are the same code in different variants. See Impact 3.
6. **bundletool from Maven** (`com.android.tools.build:bundletool:1.18.3`) has no bundled aapt2. `build-apks` needs `--aapt2=<sdk>/build-tools/<v>/aapt2`. This affects only fixtures and tests that build `.apks` (T05/A.11), not the tool.

Proto provenance: the vendored-file table below is ready to copy into `proto/README.md`. Fetched 16 Dec 2026.

| File (vendored path) | Source repo | Tag / version | Commit | Path in source | Licence | Header in file | SHA-256 |
|---|---|---|---|---|---|---|---|
| `aapt2/Resources.proto` | Google Maven `com.android.tools.build:aapt2-proto` | 9.5.3-16666295 (jar SHA-256 `b1831a9100faeb46aa353bac5b144518baea6eb69162658969e22e629f5f8f54`) | — (built from AOSP aapt2, build 16666295) | `Resources.proto` (jar root) | Apache-2.0 (POM + header) | yes: "Copyright (C) 2016 The Android Open Source Project", Apache-2.0 | `c0df9eebb09dbd60ba29be7af55a11bee7b4ef5fc21d11d14e694a337d21e503` |
| `aapt2/Configuration.proto` | same jar | 9.5.3-16666295 | — | `Configuration.proto` | Apache-2.0 | yes: "Copyright (C) 2017 The Android Open Source Project" | `a51fca4be60094c8e895f6b49188d07af64ae4fc4c65134a07e5edd6830a067b` (byte-equal to AOSP `android16-qpr2-release`, `android16-qpr1-release` and `android-16.0.0_r3`) |
| `bundletool/commands.proto` | github.com/google/bundletool | 1.18.3 | `586a43a450712a1067f3d92cf7574dee68226302` | `src/main/proto/commands.proto` | Apache-2.0 (repo `LICENSE`) | **no header** | `d2d63a5271d50305cf2c89e155ddd5c43ff88de5bd813ea49542b03d68c97356` |
| `bundletool/config.proto` | same | 1.18.3 | same | `src/main/proto/config.proto` | Apache-2.0 (repo) | **no header** | `d8c3a05ce1aff7e22e7a958b0cf5986d66b00e302b7ec6ada966e30e475633fd` |
| `bundletool/device_targeting_config.proto` | same | 1.18.3 | same | `src/main/proto/device_targeting_config.proto` | Apache-2.0 (repo) | **no header** | `ccab035d0002849c181cfe922caccf50f574e2624131ae3a121db7fabc151cd8` |
| `bundletool/targeting.proto` | same | 1.18.3 | same | `src/main/proto/targeting.proto` | Apache-2.0 (repo) | **no header** | `47f3c2f7b26f6f1ad4e083b757e203f718f6062c4b7546beacd385546e51ed36` |

- `targeting.proto` imports `google/protobuf/wrappers.proto`. That is a well-known type that ships inside `protobuf-javalite`, so it is not vendored.
- bundletool imports are bare names (`import "config.proto"`), so the bundletool files need their own proto source root.
- The aapt2 jar uses `import "Configuration.proto"`, while AOSP uses `import "frameworks/base/tools/aapt2/Configuration.proto"`.

Comparison of AOSP refs with `aapt2-proto` 9.5.3, from android.googlesource.com `platform/frameworks/base/+/<ref>/tools/aapt2/`. "Changed lines" ignores the import-path line except where noted.

| AOSP ref | Commit of ref | `Resources.proto` | `Configuration.proto` |
|---|---|---|---|
| `main` | `1cdfff555f4a21f71ccc978290e2e212e2f8b168` | jar adds `readwrite_flag_config_value = 9`, `uses_readwrite_feature_flags = 4`, `flag_negated = 6`, `flag_name = 7` | jar adds `sdk_version_minor = 27`, `reserved 28 to max` |
| `android16-qpr2-release` | `45034f0663f960d9ee5fb0a101a4732b71f6e2f4` | jar adds `uses_readwrite_feature_flags = 4`, `flag_negated = 6`, `flag_name = 7` (closest) | **equal** |
| `android-16.0.0_r3` | `33b96ce8a122757002e5040ac59824bd7a262e00` | 12 changed lines | equal |
| `android-16.0.0_r1`, `_r2`, `android16-release` | — | 12 changed lines | 7 changed lines |
| `android-15.0.0_r1` | — | 26 changed lines | 7 changed lines |

## Impact on DESIGN (section and data file, proposed new text; or "none")

1. **Appendix A.13, "Protobuf sources", aapt2 bullet.** Replace with:
   > aapt2 `Resources.proto` and `Configuration.proto`, copied from `com.android.tools.build:aapt2-proto:<pinned AGP version>` (Apache-2.0, AOSP headers kept; jar SHA-256 in `proto/README.md`). The public AOSP branches lag the protos AGP ships (M0-02). The fields are a superset, so older APKs and AABs still parse. When AGP is bumped, re-copy and diff.

   In **Appendix B**, the protos row "from AOSP `frameworks/base/tools/aapt2/` … pinned tags" changes to match. The note "`aapt2-proto` … used only at M0" becomes "source of the vendored aapt2 protos; not a build dependency".
2. **Appendix A.19, `ResourceTable` and "Default configuration".** The rule "the other configurations go into one INFO line" can hide the configuration most devices actually use (Evidence 2). Proposed text:
   > NSC rules run on **every** configuration of the NSC resource. A finding from a non-default configuration names its qualifiers ("applies on API 24+"). The INFO line stays only for configurations that produce no finding of their own.

   This touches P13/P14 scope (NSC analyzer) by perhaps +1 h. Owner decision: Open point 3.
3. **Appendix A.19, APKS row.** `splits/*.apk` includes per-SDK variants of the same split (`base-master.apk`, `base-master_2.apk`, `base-master_3.apk`), which repeats every finding. Proposed:
   > scan the APKs of **one** variant: the variant with the highest `targeting.sdk_version` minimum, ties broken by variant number. List the other variants in the report header.

   This rule is my proposal; you may prefer "all variants, deduplicated by asset identity".
4. **A.19 / normaliser: one qualifier-string format** for both front ends. Proposed: aapt2 style without a leading dash (`v24`, `night-v24`), built from the protobuf `Configuration` fields and from ARSCLib `ResConfig.getQualifiers()` with the leading `-` removed.
5. **A.11 / T05 (fixtures):** "bundletool from Google Maven needs `--aapt2` from the SDK build-tools to run `build-apks`".
6. **Appendix G, E3 row:** set to "Answered 16 Dec 2026 (M0-02); aapt2 protos come from `aapt2-proto` (see A.13); bundletool protos have no headers (NOTICE carries the licence)".
7. **Appendix B pins:** `protobuf = "4.37.0"`, `protobuf-plugin = "0.10.1"`. M0-08 confirms these with the other pins.

## Open points for the owner

1. **aapt2 proto source.** Do you accept copying from `aapt2-proto` 9.5.3 (exact match with AGP) instead of an AOSP tag? I recommend it. The other choice is `android16-qpr2-release` (commit `45034f06`): public git history, but it lacks 3 fields we don't use.
2. **bundletool protos have no licence headers.** The repository is Apache-2.0. Apache-2.0 does not require a per-file header. I propose:
   - keep the files byte-identical;
   - state the source and licence in `proto/README.md` and NOTICE;
   - put the Apache-2.0 LICENSE text next to them in `proto/src/main/proto/bundletool/LICENSE`.

   Adding our own header to each file is the alternative; I would not edit third-party files.
3. **NSC configurations (Impact 2):** should rules run on every configuration (+~1 h in P13/P14), or keep the INFO line?
4. **.apks variants (Impact 3):** scan one variant, or all variants with deduplication?
5. The test keystore `testapp/app/spike-test-only.p12` (password in the build file, "test only") is in the spike folder and would be committed with it. That is the same pattern as the zoo keys in A.11. Tell me if you'd rather keep it out of git.

### Owner decisions (17 Dec 2026)

1. **Accepted:** aapt2 protos are copied from `aapt2-proto` (Impact 1 as written).
2. **Accepted:** bundletool protos stay byte-identical. Source and licence go in `proto/README.md` and NOTICE, plus the Apache-2.0 text in `proto/src/main/proto/bundletool/LICENSE`.
3. **Every configuration:** NSC rules run on every configuration (Impact 2 as written; P13/P14 +~1 h).
4. **All variants, with deduplication.** This replaces the one-variant text in Impact 3. Proposed A.19 APKS text:
   > scan the APKs of **all** variants in `toc.pb`. Findings are deduplicated by asset identity (same rule, same normalised location and same content hash of the file it came from). A finding seen in several variants is reported once, with the variant numbers listed in its evidence. The report header lists the variants scanned.
5. **Commit it:** `spike-test-only.p12` stays in git with the spike.

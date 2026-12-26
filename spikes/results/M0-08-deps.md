# M0-08: Dependency pinning and Gradle version
Date: 2026-12-17   Agent session: M0-08   Appendix G items: — (Appendix B, A.13)

## Answer (one paragraph, yes/no first)

**Yes.** Every v0.1 coordinate in Appendix B exists at the stated version, and that version is the newest stable one. The four `<M0>` values are now pinned:
- protobuf **4.37.0** (runtime and protoc);
- protobuf Gradle plugin **0.10.1**;
- JUnit BOM **6.1.3**;
- CycloneDX Gradle plugin **3.6.1**.

The newest stable Gradle is **9.9.4**, with distribution SHA-256 `b2e94884…f9b`. `gradle/libs.versions.toml` is written at the repo root, and the wrapper now pins the checksum.

No GPL, AGPL or MPL code ships. The only dual licence is JNA (LGPL-2.1-or-later **or** Apache-2.0), used under Apache-2.0 as already recorded. EPL-2.0 (JUnit) is test-only.

**Two findings change the plan:**
1. **dexlib2 pulls Guava 31.1-android from Feb 2022**, which has 3 open advisories, including CVE-2023-2976 and a 2026 deserialization memory issue, all fixed in 33.7.2. It also pulls jsr305 and j2objc 1.3 from 2017. A constraint to **Guava 33.8.0-android** (no advisories) gives byte-for-byte identical dexlib2 results on the whole M0-01 corpus.
2. **cyclonedx-core-java 13.5.0 (tests) brings networknt 2.0.8.** Gradle upgrades it to our 3.0.9, and then cyclonedx-core's `validate()` **crashes** (`NoSuchMethodError`). Its parser still works. The interop test must use cyclonedx-core for **parsing only**; our own networknt validator does the schema check.

## Method (commands run, inputs used with SHA-256, versions)

- `maven-metadata.xml` plus a POM `HEAD`/GET for every row, from Google Maven (`dl.google.com/android/maven2`), Maven Central (`repo1.maven.org`) and the Gradle Plugin Portal (`plugins.gradle.org/m2`). Licences were read from the POM, following parent POMs where the child has none.
- Transitive dependencies: throwaway project `spikes/m008-deps/` reads the new catalog, resolves a "shipped" set (A.13 repository rules, networknt slim) and a "tests" set, and walks the resolution graph (`./gradlew -p spikes/m008-deps deps`). Its `interop` task runs cyclonedx-core on the official `valid-cryptography-full-1.7.json` with both sets on the classpath.
- Guava check: `spikes/e1-dexlib2` gained a `-PguavaNew` switch. I ran the full M0-01 run with and without it and diffed the output.
- Vulnerabilities: OSV.dev `query`/`querybatch` for Guava 31.1-android / 33.8.0-android and 13 shipped libraries.
- Gradle: `services.gradle.org/versions/current` gives 9.9.4 (build 2026-12-10, commit `2ba2e761`); the checksum comes from `services.gradle.org/distributions/gradle-9.9.4-bin.zip.sha256`.

## Evidence (output excerpts; primary-source links with file path + line + commit/tag)

### v0.1 rows (r8 and fastexcel skipped as instructed)

| Coordinates | Version | Published | Licence (POM) | Repo | Newest stable? |
|---|---|---|---|---|---|
| `com.android.tools.smali:smali-dexlib2` | 3.0.10 | 04 Sep 2026 | BSD-3-Clause | Google Maven | yes |
| `com.android.tools.smali:smali` (tests) | 3.0.10 | 04 Sep 2026 | BSD-3-Clause | Google Maven | yes |
| `com.android.tools.build:apksig` | 9.5.3 | 25 Nov 2026 | Apache-2.0 | Google Maven | yes (9.6.0-rc01 is a pre-release) |
| `com.android.tools.build:apksig` on **Central** | 2.3.0 | 06 Mar 2017 | Apache-2.0 | Central | **blocked by the content filter** (A.13 `exclusiveContent`) |
| `com.google.protobuf:protobuf-kotlin-lite` / `protobuf-javalite` / `protoc` | **4.37.0** | 09 Dec 2026 | BSD-3-Clause (parent POM) | Central | yes (5.38.0-RC1 is a pre-release) |
| `com.google.protobuf` Gradle plugin | **0.10.1** | 04 Nov 2026 | BSD-3-Clause (Central POM; the marker POM has none) | Plugin Portal | yes |
| `io.github.reandroid:ARSCLib` | 1.4.0 | 01 Jul 2026 | Apache-2.0 | Central | yes |
| `org.bouncycastle:bcprov/bcpkix-jdk18on` (+ `bcutil`) | 1.87 | 11 Nov 2026 | Bouncy Castle Licence (MIT) | Central | yes |
| `org.cyclonedx:cyclonedx-core-java` (tests) | 13.5.0 | 12 Nov 2026 | Apache-2.0 | Central | yes |
| `org.cyclonedx.bom` Gradle plugin | **3.6.1** | 13 Nov 2026 | Apache-2.0 (repo LICENSE; the POM has none) | Plugin Portal | yes (Central only has the old 1.4.0, 2021) |
| `com.networknt:json-schema-validator` | 3.0.9 | 03 Nov 2026 | Apache-2.0 | Central | yes |
| `org.slf4j:slf4j-nop` / `slf4j-api` | 2.0.20 | 22 Sep 2026 | MIT (parent POM) | Central | yes (2.1.0-alpha1 is a pre-release) |
| `org.jetbrains.kotlinx:kotlinx-serialization-json` | 1.13.0 | 11 Nov 2026 | Apache-2.0 | Central | yes |
| `org.snakeyaml:snakeyaml-engine` | 3.2 | 03 Oct 2026 | Apache-2.0 | Central | yes |
| `com.github.ajalt.clikt:clikt` | 5.2.1 | 18 Nov 2026 | Apache-2.0 | Central | yes |
| `net.fornwall:jelf` (tests) | 0.12.0 | 25 Jul 2026 | MIT | Central | yes |
| `org.apache.commons:commons-compress` (tests) | 1.28.0 | 26 Jul 2025 | Apache-2.0 (parent POM) | Central | yes (17 months; no newer release; Apache Commons active) |
| `com.code-intelligence:jazzer-junit` (tests) | 0.30.0 | 24 Feb 2026 | Apache-2.0 | Central | yes |
| `com.lemonappdev:konsist` (tests) | 1.0.0-beta.1 | 10 Oct 2026 | Apache-2.0 | Central | **beta**; newest stable is 0.18.1 |
| `org.junit:junit-bom` (tests) | **6.1.3** | 07 Aug 2026 | EPL-2.0 | Central | yes (6.2.0-M1 is a milestone); JUnit 6 needs Java 17, our target |
| Kotlin Gradle plugin | 2.5.0 | 02 Dec 2026 | Apache-2.0 | Central | yes |
| Gradle | **9.9.4** | 10 Dec 2026 | Apache-2.0 | services.gradle.org | current; SHA-256 `b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b` |

### Shipped transitive dependencies (runtime classpath, networknt slim)

| Dependency | Version | Published | Licence | Pulled by |
|---|---|---|---|---|
| `com.google.guava:guava` | 31.1-android → **33.8.0-android** (proposed) | 28 Feb 2022 → 2026 | Apache-2.0 | dexlib2 |
| `failureaccess`, `listenablefuture` (empty) | 1.0.1 → 1.0.3 | 2018 | Apache-2.0 | Guava |
| `jsr305` 3.0.2, `checker-qual` 3.12.0, `error_prone_annotations` 2.11.0, `j2objc-annotations` 1.3 | — | 2017–2022 | Apache-2.0 / MIT | Guava 31.1; with 33.8: `jspecify` 1.0.1, `error_prone_annotations` 2.52.0, `j2objc-annotations` 3.1 instead |
| `bcutil-jdk18on` | 1.87 | 11 Nov 2026 | Bouncy Castle (MIT) | bcpkix |
| `tools.jackson.core:jackson-core/databind`, `jackson-bom` | 3.1.8 | 18 Oct 2026 | Apache-2.0 | networknt |
| `com.fasterxml.jackson.core:jackson-annotations` | 2.21 | 18 Jan 2026 | Apache-2.0 | networknt (Jackson 3 uses the 2.x annotations) |
| `com.ethlo.time:itu` | 1.17.0 | 07 Oct 2026 | Apache-2.0 | networknt |
| `slf4j-api` | 2.0.20 | 22 Sep 2026 | MIT | networknt |
| `mordant*` (core, jvm, jvm-jna, jvm-ffm, jvm-graal-ffi) | 3.1.1 | 04 Nov 2026 | Apache-2.0 | clikt |
| `com.github.ajalt.colormath:colormath` | 3.7.0 | 30 Aug 2026 | MIT | mordant |
| `net.java.dev.jna:jna` | 5.19.1 | 12 Jun 2026 | LGPL-2.1-or-later **or** Apache-2.0 | mordant-jvm-jna |
| `clikt-core` | 5.2.1 | 18 Nov 2026 | Apache-2.0 | clikt |
| `kotlinx-serialization-core` (+ bom) | 1.13.0 | 11 Nov 2026 | Apache-2.0 | serialization-json |
| `org.jetbrains:annotations` | 13.0 | 17 Dec 2013 | Apache-2.0 | kotlin-stdlib (annotations only) |
| `kotlin-stdlib` | resolves to 2.5.0 in the real build (the plugin aligns it; 2.4.21 here without the plugin) | — | Apache-2.0 | all Kotlin libraries |

OSV.dev: **0 advisories** for apksig 9.5.3, ARSCLib 1.4.0, bcprov 1.87, protobuf-javalite 4.37.0, networknt 3.0.9, jackson-databind 3.1.8, jackson-annotations 2.21, itu 1.17.0, snakeyaml-engine 3.2, kotlinx-serialization-json 1.13.0, clikt 5.2.1, JNA 5.19.1, commons-compress 1.28.0. **Guava 31.1-android: 3** (GHSA-5mg8-w23w-74h3 / CVE-2020-8908; GHSA-7g45-4rm6-3mm3 / CVE-2023-2976; GHSA-xxph-c9ww-hj94 / CVE-2026-102554, fixed in 33.7.2-android). **Guava 33.8.0-android: 0.**

Guava swap check: the full `e1-dexlib2` run (84 lines) differs only in the timing column and in the SHA-256 of two zips the spike rebuilds each run. Class, method, string and type counts and the error column (0) are identical, including the DEX 041 container sections and Aegis.

### Test-only transitive dependencies (flagged items)

- `smali` pulls `antlr` 2.7.7 (2007), `antlr`/`antlr-runtime` 3.5.2 and `ST4` 4.0.8 (2014), `stringtemplate` 3.2.1 (2009), all BSD, and `jcommander` 1.85 (Apache-2.0). **They are unmaintained for more than 18 months but test-only**, used only to build hand-made DEX fixtures.
- `konsist` 1.0.0-beta.1 pulls `kotlin-compiler-embeddable` 2.4.21, `kotlin-reflect` 1.6.10 and `kotlinx-coroutines` 1.9.0. Test-only.
- `cyclonedx-core-java` 13.5.0 pulls Jackson 2.22.4 (+ xml, yaml), `woodstox` 7.2.0, `stax2-api` 4.3.0 (BSD-2), `commons-io`, `commons-codec`, `commons-lang3`, `org.yaml:snakeyaml` 2.5 and **networknt 2.0.8**.
- Interop run with both sets on one classpath:
  ```
  parse OK: components=4
  validate FAILED: java.lang.NoSuchMethodError: 'java.lang.Object com.networknt.schema.serialization.DefaultNodeReader$Builder.jsonMapper(com.fasterxml.jackson.databind.ObjectMapper)'
  ```

### Licence flags (step 5)
- GPL/AGPL/MPL: **none**.
- LGPL: only as one side of JNA's dual licence; used under Apache-2.0 (already in App B and NOTICE).
- EPL-2.0: JUnit 6.1.3, test-only.
- Unmaintained for more than 18 months: shipped, only annotation jars that disappear with Guava 33.8, plus `org.jetbrains:annotations` 13.0, which Kotlin itself pulls; test-only, the antlr family. None blocks.

### Files written
- `gradle/libs.versions.toml`: exactly the Appendix B shape, with the `<M0>` values pinned, plus one `guava` version and library entry for the constraint (Impact 1).
- `gradle/wrapper/gradle-wrapper.properties`: added `distributionSha256Sum=b2e94884…f9b`. `./gradlew --version` still reports Gradle 9.9.4. The checksum is checked when the distribution is downloaded, so a fresh machine or CI verifies it.

## Impact on DESIGN (section and data file, proposed new text; or "none")

1. **Appendix B, new row after dexlib2:** "| Guava (constraint) | `com.google.guava:guava` | 33.8.0-android | Apache-2.0 | Central | dexlib2 3.0.10 pulls 31.1-android (Feb 2022; CVE-2020-8908, CVE-2023-2976, CVE-2026-102554). `:analyzers` declares `constraints { implementation(libs.guava) }`; dexlib2 output identical on the M0-01 corpus (M0-08). Drops jsr305/checker-qual 2017–2021 jars. |". Update the dexlib2 row: "Pulls Guava 31.1-android → raised to 33.8.0-android (M0-08)".
2. **Appendix B, cyclonedx-core row:** "Tests only, **parsing only**: `JsonParser().parse()` to check our CBOM against its model. Never call its `validate()`: it needs networknt 2.x, and the shared classpath resolves 3.0.9 (`NoSuchMethodError`, M0-08). Schema validation is our networknt validator. A Konsist rule forbids `org.cyclonedx.parsers.*.validate` in tests."
3. **Appendix B, catalog:** replace the `<M0>` values with protobuf `4.37.0`, protobuf-plugin `0.10.1`, junit `6.1.3`, cyclonedx-gradle `3.6.1`; add `guava`. Heading: "(checked 15 Dec 2026; pinned 17 Dec 2026, M0-08)".
4. **Appendix B rows:** Tool SBOM "latest at M0" → "3.6.1 (13 Nov 2026)"; Unit tests "latest at M0" → "6.1.3 (7 Aug 2026), needs Java 17". Konsist row: add "newest stable is 0.18.1; the beta pulls kotlin-compiler-embeddable 2.4.21 (test-only)".
5. **Appendix B footer:** "Unmaintained dependencies: none shipped after the Guava constraint; test-only, smali's antlr 2.7.7/3.5.2 and ST4 (2007–2014)."
6. **A.13 / §12:** Gradle 9.9.4 with `distributionSha256Sum=b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b` in the wrapper properties (set in M0-08).

## Open points for the owner

1. **Force Guava 33.8.0-android over dexlib2's 31.1?** The tests show no change in results, and it removes 3 known advisories from the shipped tool. A bank scanner shipping a library with open CVEs would be noticed in the tool's own SBOM. I recommend yes; it's already in the catalog and easy to drop.
2. **cyclonedx-core parse-only in tests (Impact 2)?** The alternative is a separate test module with its own classpath, which is more build work for no gain. I recommend parse-only.
3. **Konsist 1.0.0-beta.1 or stable 0.18.1?** The design picked the beta. It's test-only, and ArchUnit stays the fallback. I recommend keeping the beta unless P01 shows a problem.

Decided 17 Dec 2026 (owner): yes to all three (Guava constraint, cyclonedx-core parse-only, keep Konsist beta). Applied the same day to DESIGN Appendix B.

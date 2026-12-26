# M0-06: APK Signing Block IDs from primary sources (E2 parts a and b)
Date: 2026-12-17   Agent session: M0-06   Appendix G items: E2

## Answer (one paragraph, yes/no first)

**Part b: yes for 7 of the 8 IDs, no for Play frosting. Part a: yes, all found in the Android 17 platform source.**

**Part b.** The v2, v3 and v3.1 signature-scheme IDs, both source-stamp IDs, verity padding and AGP dependency info are all confirmed in Google source code shipped on Google Maven: apksig 9.5.3 and apkzlib 9.5.3 sources jars. The v2/v3/v3.1 IDs are confirmed again in the Android 17 platform verifier. **Play frosting: not found** in any primary source searched. The value people often quote (`0x2146444e`) appears in no bundletool, apksig or apkzlib class.

**Part a.** The **Android 17 platform verifier** (`frameworks/base`, tags `android-17.0.0_r1` and `_r2`) contains:
- the v3.2 block ID **`0x70e1c89f`**;
- two **stripping-protection attributes** that v3.0/v3.1 signers carry, hybrid min-SDK **`0xbf940529`** and hybrid max-SDK **`0x9f06b79c`**;
- the **ML-DSA signature algorithm ID `0x0501`**, with the public-key OIDs ML-DSA-65 `2.16.840.1.101.3.4.3.18` and ML-DSA-87 `2.16.840.1.101.3.4.3.19`.

The platform also shows **what the block must contain**: exactly two signers with the same SDK range (`VERIFICATION_V32_SDK_RANGE_MISMATCH` otherwise). It also shows **how stripping is detected**: a v3.0/v3.1 signer with the hybrid attributes but no v3.2 block raises `VERIFICATION_V32_BLOCK_STRIPPED`.

apksig is **still without v3.2**: 9.6.0-rc01, the newest on Google Maven on 17 Dec 2026, has a sources jar byte-identical to 9.5.3's. So v3.2 needs our own block reader. That was already the v0.1 plan (§5.4).

## Method (commands run, inputs used with SHA-256, versions)

Desk check only, no product code.

- **apksig 9.5.3**, `com.android.tools.build:apksig:9.5.3-sources.jar` from the Gradle cache (Google Maven), SHA-256 `c7a0f43d1e40fdf39725ac090f5c7bbaeae82d1e0bfd9cf2ee507a70eb5136b5`. Binary jar SHA-256 `7ae2e5980c77d853e3513074ee7c822bbdcdcde1668889d17faa7fe8bc8aa821`. Grep over all `.java` files for block and attribute constants.
- **apksig 9.6.0-rc01**: Google Maven `maven-metadata.xml` lists `… 9.6.0-alpha09, 9.6.0-rc01` (newest). Downloaded `apksig-9.6.0-rc01-sources.jar` into `spikes/e2-signing-ids-src/` (git-ignored). Its SHA-256 is `c7a0f43d…b5`, **identical to 9.5.3**. Grep for `V32|V3_2|ML_DSA|MLDSA` finds nothing.
- **apkzlib 9.5.3** (AGP's zip and signing library), `com.android.tools.build:apkzlib:9.5.3-sources.jar`, SHA-256 `d161f3dd138ff7bb9050065b747cb930d34d67a70f8eaa494dc9523b5f668b98`.
- **Play frosting search:**
  - class files of bundletool 1.18.3, apksig 9.5.3 and apkzlib 9.5.3 searched for the bytes `21 46 44 4e` (the big-endian form of `0x2146444e` in a class constant pool);
  - all apksig/apkzlib sources grepped for `frost`;
  - the Android 17 `frameworks/base/core/java/android/util/apk/` files listed and read.

  Play adds frosting server-side, and no public Google code writes or names it.
- **Android 17 platform:** `https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-17.0.0_r2/core/java/android/util/apk/<file>?format=TEXT` (base64, decoded).
  - Tag `android-17.0.0_r2` = commit `008444ab4b0b846a884dcbe6de97d8d5cd4e7451`; `android-17.0.0_r1` = `94b4c163b7dfe5ce3607f7bb8456f9573f7de57d` (same IDs, different line numbers).
  - Files read: `ApkSignatureSchemeV2Verifier.java`, `ApkSignatureSchemeV3Verifier.java` (r2 SHA-256 `586b62ed…f8c0`), `ApkSigningBlockUtils.java` (r2 SHA-256 `108c5b6e…1fda`), `ApkSignatureVerifier.java` and `SourceStampVerifier.java`.

## Evidence (output excerpts; primary-source links with file path + line + commit/tag)

### Part b: known IDs

| Constant | Value | Primary source (file:line) | Status |
|---|---|---|---|
| APK Signature Scheme v2 | `0x7109871a` | apksig 9.5.3 `com/android/apksig/internal/apk/v2/V2SchemeConstants.java:23`; Android 17 r2 `core/java/android/util/apk/ApkSignatureSchemeV2Verifier.java:77` | found |
| v3 | `0xf05368c0` | apksig 9.5.3 `…/internal/apk/v3/V3SchemeConstants.java:25`; Android 17 r2 `ApkSignatureSchemeV3Verifier.java:80` | found |
| v3.1 | `0x1b93ad61` | apksig 9.5.3 `V3SchemeConstants.java:26`; Android 17 r2 `ApkSignatureSchemeV3Verifier.java:81` | found |
| Source stamp V1 | `0x2b09189e` | apksig 9.5.3 `…/internal/apk/stamp/SourceStampConstants.java:23` | found |
| Source stamp V2 | `0x6dff800d` | apksig 9.5.3 `SourceStampConstants.java:24` | found |
| Verity padding | `0x42726577` | apksig 9.5.3 `…/internal/apk/ApkSigningBlockUtils.java:100`; also apkzlib 9.5.3 `com/android/tools/build/apkzlib/utils/SigningBlockUtils.java:47` | found |
| AGP dependency info | `0x504b4453` | apkzlib 9.5.3 `com/android/tools/build/apkzlib/sign/SigningExtension.java:92` (`DEPENDENCY_INFO_BLOCK_ID`; written with `sdkDependencyData`) | found |
| Play frosting | (`0x2146444e` quoted in blogs) | searched: bundletool 1.18.3, apksig 9.5.3/9.6.0-rc01, apkzlib 9.5.3 (classes and sources), Android 17 `util/apk/*` | **not found** |

apksig also treats verity padding and both source stamps as non-signature blocks it drops when re-signing (`DefaultApkSignerEngine.java:179–188`, `DISCARDED_SIGNATURE_BLOCK_IDS`). That supports listing them "at no severity".

Other attributes seen, for reference (not block IDs):
- v2 `STRIPPING_PROTECTION_ATTR_ID` `0xbeeff00d` (apksig `V2SchemeConstants.java:24`; Android 17 `ApkSignatureSchemeV2Verifier.java:400`);
- v3 `PROOF_OF_ROTATION_ATTR_ID` `0x3ba06f8c`, `ROTATION_MIN_SDK_VERSION_ATTR_ID` `0x559f8b02`, `ROTATION_ON_DEV_RELEASE_ATTR_ID` / `SIGNER_TARGETS_DEV_RELEASE_ATTR_ID` `0xc2a6b3ba`.

### Part a: v3.2 (Android 17 `frameworks/base`, tag `android-17.0.0_r2`, commit `008444ab`)

| Constant | Value | File:line (r2) | r1 line |
|---|---|---|---|
| `APK_SIGNATURE_SCHEME_V32_BLOCK_ID` | `0x70e1c89f` | `core/java/android/util/apk/ApkSignatureSchemeV3Verifier.java:82` | 80 |
| `HYBRID_MIN_SDK_VERSION_ATTR_ID` (stripping protection, in v3.0/v3.1 signers) | `0xbf940529` | same file `:656` | 624 |
| `HYBRID_MAX_SDK_VERSION_ATTR_ID` | `0x9f06b79c` | same file `:657` | 625 |
| `SIGNATURE_ML_DSA` (signature algorithm ID) | `0x0501` | `core/java/android/util/apk/ApkSigningBlockUtils.java:480` | — |
| ML-DSA key OIDs | `2.16.840.1.101.3.4.3.18` (ML-DSA-65), `…3.19` (ML-DSA-87) | `ApkSigningBlockUtils.java:57–58`, accepted at `:617` | — |
| ML-DSA content digest | `CONTENT_DIGEST_CHUNKED_SHA512` (`:549–552`); JCA key algorithm "ML-DSA" (`:602–605`) | `ApkSigningBlockUtils.java` | — |

How the platform uses them, with excerpts from `ApkSignatureSchemeV3Verifier.java` r2:
- **Lookup order (`:158–181`):** if `android.security.Flags.apkPqcHybridSigning()` is on, look for v3.2 first, then v3.1, then v3. A missing v3.2 block (`SignatureNotFoundException`) or a v3.2 block targeting a later platform (`PlatformNotSupportedException`) is "expected" and falls back.
- **Block content (`:397–421`):** "The hybrid block should contain exactly two signers targeting the same SDK range". Otherwise `VERIFICATION_V32_SDK_RANGE_MISMATCH`.
- **Stripping protection (`:754–779`, `:826–850`):** v3.0/v3.1 signers may carry `HYBRID_MIN/MAX_SDK_VERSION` attributes. If they do and no v3.2 block was seen: `VERIFICATION_V32_BLOCK_STRIPPED`, with the message "Expected a v3.2 signing block targeting SDK version X to Y, but a v3.2 block was not found". A max attribute without a min attribute gives `VERIFICATION_V32_MAX_ATTR_WITHOUT_MIN_ATTR`, and a range that differs gives `VERIFICATION_V32_SDK_ATTR_MISMATCH`.
- Every v3.2 path sits behind the feature flag `android.security.Flags.apkPqcHybridSigning()`, which is used 8 times in the file. On devices where the flag is off, v3.2 is ignored and v3/v3.1 apply.

### Proposed knowledge file: `analyzers/src/main/resources/cbomatic/knowledge/signing-blocks.yaml` (A.16)

```yaml
# APK Signing Block IDs. Loaded strictly (A.4 loader). Every entry cites a primary source.
schemaVersion: 1
blocks:
  - { id: 0x7109871a, name: "APK Signature Scheme v2",  kind: signature,    source: "apksig 9.5.3 V2SchemeConstants.java:23; AOSP android-17.0.0_r2 ApkSignatureSchemeV2Verifier.java:77", licence: Apache-2.0 }
  - { id: 0xf05368c0, name: "APK Signature Scheme v3",  kind: signature,    source: "apksig 9.5.3 V3SchemeConstants.java:25; AOSP android-17.0.0_r2 ApkSignatureSchemeV3Verifier.java:80", licence: Apache-2.0 }
  - { id: 0x1b93ad61, name: "APK Signature Scheme v3.1", kind: signature,   source: "apksig 9.5.3 V3SchemeConstants.java:26; AOSP android-17.0.0_r2 ApkSignatureSchemeV3Verifier.java:81", licence: Apache-2.0 }
  - { id: 0x70e1c89f, name: "APK Signature Scheme v3.2 (hybrid, Android 17)", kind: signature, source: "AOSP android-17.0.0_r2 (008444ab) core/java/android/util/apk/ApkSignatureSchemeV3Verifier.java:82", licence: Apache-2.0 }
  - { id: 0x2b09189e, name: "Source stamp V1",          kind: non-signature, source: "apksig 9.5.3 SourceStampConstants.java:23", licence: Apache-2.0 }
  - { id: 0x6dff800d, name: "Source stamp V2",          kind: non-signature, source: "apksig 9.5.3 SourceStampConstants.java:24", licence: Apache-2.0 }
  - { id: 0x42726577, name: "Verity padding",           kind: non-signature, source: "apksig 9.5.3 ApkSigningBlockUtils.java:100; apkzlib 9.5.3 SigningBlockUtils.java:47", licence: Apache-2.0 }
  - { id: 0x504b4453, name: "Build dependency metadata (AGP), encrypted for Google Play", kind: non-signature, source: "apkzlib 9.5.3 sign/SigningExtension.java:92 DEPENDENCY_INFO_BLOCK_ID", licence: Apache-2.0 }
  # Play frosting: no primary source found (M0-06). Not listed; such a block is reported as INFO "unknown signing block".
v3Attributes:            # inside v3.0 / v3.1 signer additional attributes
  - { id: 0xbf940529, name: "hybrid min SDK version (v3.2 stripping protection)", source: "AOSP android-17.0.0_r2 ApkSignatureSchemeV3Verifier.java:656", licence: Apache-2.0 }
  - { id: 0x9f06b79c, name: "hybrid max SDK version (v3.2 stripping protection)", source: "AOSP android-17.0.0_r2 ApkSignatureSchemeV3Verifier.java:657", licence: Apache-2.0 }
signatureAlgorithms:     # additions to the apksig-known list (0x0101–0x0425)
  - { id: 0x0501, name: "ML-DSA", digest: CHUNKED_SHA512, keyOids: ["2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19"], source: "AOSP android-17.0.0_r2 ApkSigningBlockUtils.java:57-58,480,549-552,602-605", licence: Apache-2.0 }
```

## Impact on DESIGN (section and data file, proposed new text; or "none")

1. **§5.4, known IDs:** change "Play frosting (ID from a primary source, M0 E2)" to "Play frosting: no primary source (M0-06), so it is not on the list, and a frosting block shows as INFO 'unknown signing block'". Add **v3.2 `0x70e1c89f`** to the known signature IDs. Move the list into `signing-blocks.yaml` (A.16, content above).
2. **§5.4, v3.2 paragraph:** replace "the block ID and the stripping-protection attribute IDs are open … disabled" with:
   > **v3.2** (Android 17): block `0x70e1c89f`, signature algorithm ML-DSA `0x0501` (key OIDs ML-DSA-65/87), from AOSP `android-17.0.0_r2` `ApkSignatureSchemeV3Verifier` / `ApkSigningBlockUtils` (M0-06). apksig ≤ 9.6.0-rc01 does not know v3.2, so the **own block reader** parses its signer list: per signer `minSdk`, `maxSdk`, the signature algorithm IDs and the certificate key OID. **v3.2 presence is reported** (algorithm assets per signer). Stripping check: our reader also parses the v3.0/v3.1 signers' additional attributes. `0xbf940529` / `0x9f06b79c` present with no v3.2 block → `SIGN-V32-STRIPPED`. The platform only checks v3.2 when its feature flag `apkPqcHybridSigning` is on; the report says "Android 17+ with PQC hybrid signing enabled". ML-DSA signature **verification** stays v0.3.
3. **§7.3 / A.4 rules:**
   - **`SIGN-V32-STRIPPED`: enable.** Match: any v3.0/v3.1 signer with the hybrid-min attribute and no v3.2 block. Status WEAK_NOW, CRITICAL, vendor-now (unchanged). Source: "AOSP android-17.0.0_r2 ApkSignatureSchemeV3Verifier.java:826–850 (`VERIFICATION_V32_BLOCK_STRIPPED`)".
   - **`HYB-APK-V32`: enable**, with a content condition (Appendix I #9 "presence alone may not prove hybrid signing"). Fire only if the v3.2 block has **exactly two signers with the same SDK range, one with algorithm `0x0501` and one with a classical algorithm**. Otherwise add the signal `ANOMALOUS-INPUT` and no hybrid claim. HYBRID, INFO, none.
4. **§3.3 item 14 / budget:** parsing v3 signer attributes and the v3.2 signer list in our own reader adds about **2 h** to P13/P14 (the reader was ~150 lines). Fixtures: `SigningBlockBuilder` (A.18) gains a v3.2 block with 2 signers (`0x0501` + `0x0103`), the same with a range mismatch, and a v3.1 signer with `0xbf940529` and no v3.2 block (stripped).
5. **Appendix G, E2 row:** "Answered 17 Dec 2026 (M0-06): (b) all known IDs cited (apksig/apkzlib 9.5.3), frosting not found; (a) v3.2 `0x70e1c89f`, hybrid attrs `0xbf940529`/`0x9f06b79c`, ML-DSA `0x0501` from AOSP android-17.0.0_r2. No re-run before P13 needed; re-check apksig at P13 in case it adds v3.2."
6. **Appendix I #9:** add "content condition defined (M0-06): two signers, same range, one ML-DSA `0x0501`."

## Open points for the owner

1. **Enable both v3.2 rules in v0.1?** The IDs now have primary sources, so the rules can be on. The cost is about 2 h more in P13/P14 for parsing signer attributes. I recommend enabling them: "v3.2 stripped" is a CRITICAL finding that no other tool reports. The alternative is to keep both disabled and only report v3.2 presence.
2. **Play frosting.** No primary source exists, so I propose not naming it. Play-delivered APKs would then show an INFO "unknown signing block 0x…" line. If you later download one of your own apps from Play, its block ID could be added as an "own observation", labelled as such and not as a Google source. Accept?

Decided 17 Dec 2026 (owner): enable both v3.2 rules; Play frosting stays unnamed (proposal accepted with "apply edits"). Applied the same day: DESIGN §3.2, §3.3 (item 12 +1 h, item 14 +2 h, slack 15 -> 12 h), §3.4, §5.4, §7.3, A.4, A.16 `signing-blocks.yaml`, A.18, App G E2, App H, App I #9; TECHNICAL-GUIDE budget; PROMPTS P11a, P13 and the slack note.

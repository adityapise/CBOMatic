# Calibration notes for v0.1

Written by hand from the corpus scans of 22 December 2026 (ten F-Droid apps and three protected fixtures). The numbers
come from `docs/validation/v0.1.md`. FIX04 (23 December 2026) worked through points 1-5; each point says what was done.
After the fixes the corpus was scanned again from the same cache, `:tools:corpusTriage` kept the (still empty) verdicts
and `:tools:corpusReport` rewrote `v0.1.md`.

## Level per file

| File | Expected | 22 Dec | After FIX04 | Result |
|---|---|---|---|---|
| aegis | FULL | FULL | FULL | as expected |
| tusky | FULL | FULL | FULL | as expected |
| antennapod | FULL | FULL | FULL | as expected |
| openkeychain | FULL | FULL | FULL | as expected |
| conversations | FULL | FULL | FULL | as expected |
| briar | FULL | FULL | FULL | as expected |
| keepassdx | FULL | REDUCED, exit 4 | FULL, 100% of code bytes | fixed (1); the string signal no longer fires (4) |
| element | REDUCED or FULL | REDUCED, exit 4 | REDUCED, exit 0 | fixed (1); REDUCED now only from code share 85.45% (React Native / Hermes code is not analysed) |
| k9mail | FULL | MINIMAL, exit 5 | FULL | fixed (3) |
| fluffychat | MINIMAL | MINIMAL, exit 5 | MINIMAL, exit 5 | as expected, through the Flutter and code-share signals; the missing class is now a note (3) |
| zoo-packer.apk | MINIMAL | MINIMAL, exit 5 | MINIMAL, exit 5 | as expected (the missing class is the launcher activity) |
| zoo-strenc-r8.apk | REDUCED | REDUCED | REDUCED | as expected |
| zoo-media.apk | FULL | FULL | FULL | as expected |

`OBF-REFLECTION` and `OBF-DECRYPTOR` fired on no corpus file. `OBF-DECRYPTOR` now knows StringFog's two-argument shape
`(String,String)String`, but zoo-strenc-r8.apk calls its decryptor from 187 sites, below `obf-decryptor-min-sites`
200, so the signal still does not fire there. The threshold was not changed (one fixture is not a calibration).

## 1. Scanner bug: a valid DEX file is reported as broken - done

- **Seen in:** KeePassDX `classes2.dex` (the app dropped to 61.11% of code bytes) and Element `classes7.dex` (75.41%).
- **Cause:** `ConstantTracker.encode` cast each element of a `String[]` constant to `String`. An element can be a
  number there, and the cast threw `ClassCastException`. `DexIndexer.build` treated every runtime exception as a
  malformed file, so the whole DEX file was lost and the report said `DEX-CHAIN-BROKEN`.
- **Fix:** a non-string element (or a non-number element of a primitive array) makes the value runtime-determined.
  Also, an unexpected runtime exception while tracking one method no longer loses the file: that method's facts
  become runtime-determined, with the diagnostic `DEX-CONST-TRACKING-FAILED` (relative path, no exception text). A
  budget overrun or a malformed DEX still stop the file as before. Regression tests with minimal DEX files:
  `CalibrationBugsTest`.
- **Result:** KeePassDX and Element have no `DEX-CHAIN-BROKEN`; both analyse 100% of their DEX bytes. KeePassDX now
  shows the hits of `classes2.dex` (Blowfish, and Bouncy Castle's trust-all helper).

## 2. False positive: "hardcoded AES key" on random keys - done

- **Seen in:** Element (one hit) and FluffyChat (two hits), all `FIND-HARDCODED-KEY`, HIGH.
- **Cause (confirmed by a test):** the tracker forgot an array only when it was passed to a call that is not a tracked
  sink. `SecureRandom` is a tracked sink, so after `new byte[32]` and `SecureRandom.nextBytes(key)` it still saw 32
  zero bytes. The 256-bit hit had the same identity (`5242c9dccf42538d`) in both apps: an all-zero array.
- **Fix:** after a call that writes into an array the tracker forgets its content: `SecureRandom.nextBytes`,
  `Random.nextBytes`, the output-array forms of `Cipher.doFinal`/`update`, `Mac.doFinal` and `MessageDigest.digest`,
  `System.arraycopy` into it, and `Arrays.fill` with a non-constant value. Tests: `new byte[32]` +
  `SecureRandom.nextBytes` gives no `FIND-HARDCODED-KEY`; a real constant key is still found.
- **Result:** the SecureRandom hits are gone in Element and FluffyChat. Element keeps one different
  `FIND-HARDCODED-KEY`: a 7-byte constant passed as a key in `JitsiJWTFactory.create` (a real constant; TRI01 gives
  the verdict). The demo bank's hard-coded AES key is still found.

## 3. `MANIFEST-CLASSES-MISSING`: one missing class gave MINIMAL - done

- **Seen in:** K-9 Mail (a leftover activity) and FluffyChat (`FcmPushService`). Neither looks packed.
- **Change (A.15 as changed by the owner on 23 Dec 2026):** MINIMAL only when the application class or a launcher
  activity is missing, or when another protector signal is present (named protector, decryptor, dynamic loading,
  DEX outside the chain). Otherwise the signal is a note that names the classes (at most 10, then "and N more").
- **Changed again 26 Dec 2026 (C01):** the target of a launcher alias also counts as a launcher activity. More than half of
  the manifest classes missing is MINIMAL too. With another protector signal the level is now REDUCED, and MINIMAL only
  when fewer than 5 crypto calls were found in the app's own code. The text gives the count, for example "1 of 27".
- **Result:** K-9 Mail is FULL. FluffyChat stays MINIMAL through its Flutter and code-share signals; the packer fixture
  stays MINIMAL (its missing class is the launcher activity). zoo-kotlin-debug.apk became FULL and zoo-kotlin-r8.apk
  REDUCED (from OBF-REFLECTION); their only missing class is the AAB feature activity. Tests: a leftover non-launcher
  component gives a note and keeps the level; a missing launcher or application class gives MINIMAL.

## 4. `obf-string-share-percent`: stays 25 - done, no change

| File | High-entropy long strings | Share |
|---|---|---|
| zoo-strenc-r8.apk | 18 of 24 | 75.0% |
| keepassdx (22 Dec, `classes2.dex` lost) | 261 of 927 | 28.2% |
| keepassdx (after fix 1) | 306 of 1398 | 21.9% |
| next highest corpus app (antennapod) | 145 of 950 | 15.3% |

- KeePassDX's 28.2% was an effect of the lost DEX file. Measured again after fix 1 it is 21.9%, below 25%. The
  prompt's condition for raising the value to 40 (still above 25%) is not met, so `defaults.yaml` is unchanged.
- The margin is small (21.9% against 25%) and rests on one app; worth a look when the corpus grows.
- How it was measured: the shares are only printed when the signal fires, so one throwaway scan ran with the
  threshold at 1%; the value was then set back to 25 and the corpus scanned again for the report.

## 5. Other points for the owner

- **`bundled-conscrypt-unknown` for Briar and Element - fixed.** Cause: OkHttp ships a call to
  `Conscrypt.newProvider()` in every copy (for when Conscrypt is present). The stack rule took that call as proof of a
  bundled Conscrypt, so every OkHttp app got the Conscrypt stack. Now the Conscrypt stack needs Conscrypt itself in
  the app: a class under `org.conscrypt.` or a Conscrypt native library. Briar, Element and the demo bank now report
  the platform stack, and the demo bank's trust-all finding sits on the platform TLS asset. Tusky, AntennaPod and
  Conversations keep `bundled-conscrypt-unknown`: they bundle Conscrypt, and their CBOMs list a Conscrypt component.
  Test: `TlsStackTest`.
- Many hits sit inside crypto libraries (Conscrypt, Bouncy Castle) or are root certificates inside the WebRTC library.
  The verdicts (TRI01) will show whether these should have a lower severity. TRI01 answer: see section 6.
- FluffyChat is the largest file (198 MB), Element is second (74 MB). A choice is needed for the timing test (NFR-4).
  Element took about 32 seconds in this run; this is not the reference measurement.

## 6. TRI01: what the verdicts found (23 Dec 2026, no scanner change)

The verdicts are in `corpus/triage/`; the counts and the "who judged" statement are in `v0.1.md` section 3. The
maintainer's AI agent judged every hit; nothing below was fixed in TRI01. Each item is for a later fix prompt.

- **TRI01-1 (scanner bug): findings in an R8-merged lambda class spread to every place that creates it.** R8 merges
  many small lambda classes into one class (`$$ExternalSyntheticLambdaN`, or `$1`-style classes) whose method picks
  the body with a `switch` on the field `$r8$classId`. The scanner treats the class as one callee, so a sink in one
  branch is reported at every site that creates any of the merged lambdas. In Aegis, AES-256 (`KeyGenerator` +
  `init(256)` in `CryptoUtils.generateKey`) has more than 600 occurrences, among them
  `ComponentActivity.<init>`, `ComponentActivity$fullyDrawnReporter$2.invoke`, a CameraX helper,
  `AuditLogRepository.insert` and `EditEntryActivity` menu handlers, none of which do crypto. AES-GCM and the
  SHA-256 of `WEAK-DIGEST-AS-KDF` show the same. The assets and rule hits are right; only the locations (and
  through them the owner) are wrong. Side effect seen in the same component: every occurrence is listed twice with the
  same symbol and offset. Probe for the fix prompt: a fixture class `L$$ExternalSyntheticLambda0` with an int field
  `$r8$classId` and `run()` that switches on it, case 0 calling `Cipher.getInstance("AES/GCM/NoPadding")`, case 1
  calling nothing; class A creates it with id 0, class B with id 1. Expected: one occurrence, in the case-0 branch
  (or at A). Today B is expected to be listed as well, and the occurrence twice. Not fixed here.
- **TRI01-2 (not a bug; attribution limit): R8 class merging.** Aegis builds with R8 and `-dontobfuscate`; R8 still
  moves static methods into other classes. In the APK, `CryptoUtils` is defined in `androidx.sqlite.SQLite`,
  `HOTP.getHash` in `kotlin.ExceptionsKt`, androidx.biometric's `BiometricManager` in `androidx.core.util.AtomicFile`
  and zip4j's `MacBasedPRF` in `org.simpleflatmapper.ow2asm.Edge` (checked by listing the methods these DEX classes
  define). Tusky (renamed and merged) has parts of the UnifiedPush connector in `com.bumptech.glide.f` and `.g`.
  The scanner prints the real DEX names, so this is right as a location, but the owner is then the library whose
  package now holds the code (or "unattributed"). Possible later work: say in the report that the APK was built
  with R8 class merging and that owners are then less reliable; no rule change.
- **TRI01-3 (scanner gap): `GCMParameterSpec` alone becomes `UNKNOWN-ALG` "GCM".** Tusky: the Cipher name
  `AES/GCM/NoPadding` goes through Tink's `EngineFactory` helper (a caller argument, not tracked in v0.1), so the spec
  stands alone. GCM is a mode; the asset should be AES-GCM (or at least a mode, not an unknown algorithm). Verdict FP.
  Probe: a method that creates `GCMParameterSpec(128, iv)` and calls `Cipher.getInstance(name)` with `name` from a
  parameter.
- **TRI01-4 (rule precision): `WEAK-RSA-RAW` in Conscrypt `CryptoUpcalls`.** Three FP (Tusky, AntennaPod,
  Conversations). Conscrypt maps BoringSSL's padding code to `RSA/ECB/NoPadding` only for blocks BoringSSL has already
  padded for a key from another provider. Suggest: no `WEAK-RSA-RAW` for `org.conscrypt.CryptoUpcalls` (data file,
  not code), the RSA asset stays.
- **TRI01-5 (rule precision): `NSC-CLEARTEXT` on onion-only domain-configs.** Two FP (Tusky, Briar): the only
  `cleartextTrafficPermitted="true"` is a domain-config for `onion` with subdomains; Tor encrypts that traffic. Suggest:
  skip domain-configs whose domains all end in `.onion`, and keep the asset's `cleartextPermitted` fact.
- **TRI01-6 (rule precision): `FIND-KEYSTORE-CONST-PW` on `KeyStore.load(null, ...)`.** One FP (Element, Dropbox
  SDK `SSLConfig.loadKeyStore`): a null stream creates an empty store in memory; no password protects anything.
  Suggest: the rule needs a non-null stream argument.
- **TRI01-7 (owner names): owners that do not fit.** Seen: a JCA Provider class name used as the owner
  (`AESProvider` in KeePassDX, `LinuxPRNG` in Element for a Dropbox SDK certificate); app code shown as
  "unattributed" when the code package differs from the application id (KeePassDX `com.kunzisoft.keepass` against
  `com.kunzisoft.keepass.libre`); libraries not in the component table shown as "unattributed" (Ktor in K-9 Mail).
  The assets are right; only the owner text is weak.
- **Library hits and severity (answer to section 5).** 50 of the 127 judged hits are library-owned (Conscrypt,
  Bouncy Castle, WebRTC root lists, H2, Dropbox SDK, Ktor, Tink, OkHttp). Apart from TRI01-4 they are true: the asset
  is in the APK and runs in the app's process. The verdicts give no reason to lower their severity; the owner field
  (with TRI01-7 fixed) is the way to tell them apart.
- **KeePassDX `WEAK-AES-ECB`.** One FP: the KeePass AES-KDF (`AESTransformer.transformKeyInJVM`) runs ECB rounds over
  the key to stretch it, which the KDBX format fixes; it does not encrypt data. A rule exception would have to know
  this pattern; left for the owner to decide.

### 6a. FIX06: state of the TRI01 items (23 Dec 2026, rescan of the corpus)

- **TRI01-1 - done.** A finding in an R8-merged class (an int field `$r8$classId`) goes only to the creating sites whose
  constructor gets a class id of its `switch` branch (found by walking the control flow from each case; a site whose
  id is not a constant in the same block is kept). A method of a merged class without that switch (R8 horizontal
  merging, as Aegis's `Fragment$7.generateKey`) keeps its own location. Equal findings at one site are one occurrence.
  Aegis AES-256 went from more than 600 occurrences (each listed twice) to its 3 real call sites
  (`Fragment$7.generateKey` @4 and @11, `VaultFileCredentials.<init>` @7). Tests: `SyntheticClassTest` (the probe).
- **TRI01-2 - no change** (attribution limit, as written above).
- **TRI01-3 - done.** A standalone `GCMParameterSpec` is AES-GCM when an AES key or AES name is in the same method
  (Tusky's `ra/c.l`: now part of AES-GCM, SYM-OK); otherwise a mode asset (base UNKNOWN, primitive `ae`, mode `gcm`,
  status UNKNOWN) without `UNKNOWN-ALG`. The Tusky FP is gone.
- **TRI01-4 - done.** New knowledge file `rule-exceptions.yaml`: no `WEAK-RSA-RAW` when every occurrence is in
  `org.conscrypt.CryptoUpcalls`; the RSA asset and its other hits stay. The 3 FP are gone.
- **TRI01-5 - done.** New fact `cleartextOnionOnly`; `NSC-CLEARTEXT` skips cleartext that only `.onion` domain-configs
  permit; `cleartextPermitted` stays true. The 2 FP (Tusky, Briar) are gone.
- **TRI01-6 - done.** `KeyStore.load` with a stream that is null on every path records no password. The Element FP is gone.
- **TRI01-7 - done.** An unknown Provider name is never an owner (the subtree stays suppressed): Element's Dropbox
  certificates and KeePassDX's AES-KDF are now "unattributed" instead of `LinuxPRNG` / `AESProvider`. An application id
  with a flavour suffix adds its parent as an app package when the Application or launcher class lies under it:
  KeePassDX's Blowfish hits are now owned by KeePassDX. Ktor is in the component table; K-9's Ktor hits are owned by
  Ktor, which lowers QV-ECDH and QV-RSA there below MEDIUM, so they left the judged set (both were TP).
- **KeePassDX `WEAK-AES-ECB` - no change.** No rule exception in v0.1 (coordinator); the FP verdict and note stay.
- Judged hits now: 118 (113 TP, 1 FP, 4 UNSURE), see `v0.1.md` section 3.

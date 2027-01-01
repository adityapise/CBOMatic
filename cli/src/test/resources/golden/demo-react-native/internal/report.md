> Coverage: MINIMAL (0.22% of code bytes) · Confidential: contains security-sensitive information

# CBOMatic report: `com.example.demo.reactnative` `1.0` (1)
RSA in this file: 2 weak today, 0 weak but only stored in bundled code, 0 to check, 0 not determined, 2 fine today. 'Fine today' means RSA of 2048 bits or more where no rule found a weak padding or hash in use. A key size alone does not show the padding. A certificate's own SHA-1 or MD5 self-signature does not count: nothing relies on it. Such RSA needs a migration plan, not an urgent fix.


## Header

| Field | Value |
|---|---|
| Artefact | `demo-react-native.apk` |
| SHA-256 | `82372a52e06a4aa49d314818331adcc9ed31a068bedf476392a2c744230449a1` |
| Input kind | APK |
| Package | `com.example.demo.reactnative` |
| Version | `1.0` (1) |
| Evaluation date | 2027-04-16 |
| Generated on | reproducible build |
| Artefact role | `unknown` |
| Tool | CBOMatic `0.1.0-dev` |
| Rule pack | `default 2027.01.0` (2027-01-01) |
| Pin-db date | 2026-12-19 |
| Scan complete | yes |
| Exit | 5 - coverage too low: the scanner could read too little of the app's code to trust the result (MINIMAL). Results are incomplete; see Coverage. `COVERAGE_MINIMAL` |

- Debug build: SBI expects a release build.
- React Native app: of the JavaScript code, only calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode are analysed. All other JavaScript is not analysed. The CBOM lists what these calls, DEX, native strings, NSC, signing and files show. Exit 5 (coverage too low) is the default for MINIMAL coverage; use `--fail-on-coverage none` in CI once you have read the coverage section.

Warnings:

- `CBM-W001 - this is a debug build; SBI expects a release build. Scan the release build.`
- ``CBM-W003 - not all of the app's code could be read, so this list is a lower bound: React Native app: of the JavaScript code, only calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode are analysed. All other JavaScript is not analysed. The CBOM lists what these calls, DEX, native strings, NSC, signing and files show. Exit 5 (coverage too low) is the default for MINIMAL coverage; use `--fail-on-coverage none` in CI once you have read the coverage section. See the Coverage section.``

## Summary


### Counts by status, quantum status and severity

Assets counted: 18 (CALLED/CONFIG only; protector findings are listed separately).

| Status | Assets |
|---|---|
| WEAK_NOW | 6 |
| ACTION_REQUIRED | 1 |
| QUANTUM_VULNERABLE | 3 |
| LEGACY | 0 |
| UNKNOWN | 1 |
| HYBRID | 0 |
| PQC | 0 |
| QUANTUM_RESISTANT | 7 |

| Quantum status | Assets |
|---|---|
| QUANTUM_VULNERABLE | 6 |
| QUANTUM_RESISTANT | 7 |
| PQC | 0 |
| HYBRID | 0 |
| UNKNOWN | 5 |

| Severity | Rule hits |
|---|---|
| CRITICAL | 0 |
| HIGH | 2 |
| MEDIUM | 7 |
| LOW | 3 |
| INFO | 7 |

### Fix before release

- HIGH `CERT-DEBUG-SIGNER` on asset `apk-signer:41d39f1caa8fea37` (`cert:android-debug:f5b5703cd3773efd`): A release APK is signed with the Android debug certificate.
- HIGH `WEAK-RSA-LT2048` on asset `RSA-1024` (`alg:rsa-1024:b292c97846d0f39b`): RSA key shorter than 2048 bits: weak today. Found at: `assets/index.android.bundle pair (function 408) @418362`.

### Plan (dated)

- MEDIUM `WEAK-3DES-ENC` on asset `3DES` (`alg:3des:d78e295ca26a3657`): Triple DES encryption (or 2-key Triple DES in any use) is disallowed by NIST.
- MEDIUM `JS-CRYPTOJS-PASSPHRASE` on component `crypto-js` (`comp:library:crypto-js:68e9a82c97830a08`): crypto-js passphrase mode derives keys with MD5, one iteration. Check whether \`CryptoJS[.]AES[.]encrypt\` is called with a string key.
- MEDIUM `WEAK-DES` on asset `DES` (`alg:des:5ba7337cb454e4a5`): DES has a 56-bit key and can be broken today.
- MEDIUM `WEAK-PBKDF-ITER` on asset `PBKDF2` (`alg:pbkdf2:f094158c3dbd325a`): PBKDF2 iteration count below the OWASP minimum for its hash (SHA-256 600 000, SHA-512 220 000, SHA-1 1 400 000).
- MEDIUM `WEAK-RC4` on asset `RC4` (`alg:rc4:c50ce1df6cd217f3`): RC4 has known biases and can be broken today.
- MEDIUM `QV-RSA` on asset `RSA-PKCS1-1.5` (`alg:rsa-pkcs1-1-5:12cb5ee87d18637b`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `assets/index.android.bundle function 1613 @700439; assets/index.android.bundle lock (function 1249) @650814; assets/index.android.bundle named (function 1250) @650881`.
- MEDIUM `WEAK-RSA-PKCS1V15-ENC` on asset `RSA-PKCS1-1.5` (`alg:rsa-pkcs1-1-5:12cb5ee87d18637b`): RSA encryption with PKCS\#1 v1.5 padding is open to padding-oracle attacks; NIST disallowed it after 2023. Found at: `assets/index.android.bundle function 1613 @700439; assets/index.android.bundle lock (function 1249) @650814; assets/index.android.bundle named (function 1250) @650881`.
- LOW `QV-RSA` on asset `RSA-1024` (`alg:rsa-1024:b292c97846d0f39b`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. Found at: `assets/index.android.bundle pair (function 408) @418362`.
- LOW `QV-RSA` on asset `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @483348; APK Signing Block v3 signer 1 API 24-2147483647 @484809; assets/index.android.bundle function 1611 @700301`.

### Depends on Android/Play or a library owner

- LOW `QV-RSA` (Depends on Android/Play) on asset `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @483348; APK Signing Block v2 signer 1, algorithm 0x0103 @483348; APK Signing Block v3 signer 1 API 24-2147483647 @484809 (+1 more)`.

### Information

- INFO `SYM-OK` on asset `AES` (`alg:aes:0c70a96da5607a80`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-256` (`alg:aes-256:3079453204441955`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-CBC` (`alg:aes-cbc:baab5e2222e9ce4e`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-GCM` (`alg:aes-gcm:908f024c75c58b64`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `MAC-OK` on asset `HMAC-SHA-256` (`alg:hmac-sha-256:a26bc9d21ab4bf12`): HMAC with SHA-2 or SHA-3; no quantum action needed.
- INFO `UNKNOWN-ALG` on asset `Rabbit` (`alg:rabbit:411c2867089f073c`): Algorithm not classified by any rule.
- INFO `HASH-OK` on asset `SHA-256` (`alg:sha-256:93cc15dd4bec740c`): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed.

### Top 5 actions

1. HIGH `CERT-DEBUG-SIGNER` on `apk-signer:41d39f1caa8fea37` (`cert:android-debug:f5b5703cd3773efd`): Sign the release with your own release or upload key, never the debug key.
2. HIGH `WEAK-RSA-LT2048` on `RSA-1024` (`alg:rsa-1024:b292c97846d0f39b`): Use RSA keys of at least 2048 bits, and plan the move to ML-KEM or ML-DSA. Found at: `assets/index.android.bundle pair (function 408) @418362`.
3. MEDIUM `QV-RSA` on `RSA-PKCS1-1.5` (`alg:rsa-pkcs1-1-5:12cb5ee87d18637b`): Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Found at: `assets/index.android.bundle function 1613 @700439; assets/index.android.bundle lock (function 1249) @650814; assets/index.android.bundle named (function 1250) @650881`.
4. MEDIUM `WEAK-RSA-PKCS1V15-ENC` on `RSA-PKCS1-1.5` (`alg:rsa-pkcs1-1-5:12cb5ee87d18637b`): Use RSA-OAEP with SHA-256 for key transport now, and plan the move to ML-KEM. Found at: `assets/index.android.bundle function 1613 @700439; assets/index.android.bundle lock (function 1249) @650814; assets/index.android.bundle named (function 1250) @650881`.
5. MEDIUM `WEAK-3DES-ENC` on `3DES` (`alg:3des:d78e295ca26a3657`): Replace Triple DES with AES-256-GCM for new encryption and keep Triple DES only to decrypt old data.

### Dated deadlines

| Rule | Applies to | Deprecated | Disallowed | Jurisdiction |
|---|---|---|---|---|
| `QV-RSA` | RSA under 2048 bits |  | now | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA encryption with PKCS\#1 v1.5 padding |  | now | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA of 2048 bits or more, for signatures or OAEP | after 2028 | after 2032 | US federal systems (NIST page of 30 Dec 2026), reference |

These NIST dates bind US federal systems; for others they are a reference. They are for new signatures, new keys and newly protected data. Deprecated means still allowed, with some risk. NIST still allows checking old signatures, recovering old keys and reading old data (legacy use).

## Assets


### Algorithms: `3DES` (`alg:3des:d78e295ca26a3657`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle ?anon_0_ (function 84) @373448` |
| Source | observed |

- MEDIUM `WEAK-3DES-ENC` (Plan (dated)): Triple DES encryption (or 2-key Triple DES in any use) is disallowed by NIST. What to do: Replace Triple DES with AES-256-GCM for new encryption and keep Triple DES only to decrypt old data. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 2 Table 1; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `AES` (`alg:aes:0c70a96da5607a80`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle all (function 78) @373221; assets/index.android.bundle deep (function 79) @373258; assets/index.android.bundle inline (function 1608) @700142 (+2 more)` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-256` (`alg:aes-256:3079453204441955`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lcom/example/demo/reactnative/MainActivity;->seal(Ljava/lang/String;)[B @4; classes.dex Lcom/example/demo/reactnative/MainActivity;->seal(Ljava/lang/String;)[B @13` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-CBC` (`alg:aes-cbc:baab5e2222e9ce4e`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle lock (function 403) @418123` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-GCM` (`alg:aes-gcm:908f024c75c58b64`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | HIGH, MEDIUM |
| Evidence | `assets/index.android.bundle function 1610 @700242; classes.dex Lcom/example/demo/reactnative/MainActivity;->seal(Ljava/lang/String;)[B @55` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `DES` (`alg:des:5ba7337cb454e4a5`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle named (function 77) @373184` |
| Source | observed |

- MEDIUM `WEAK-DES` (Plan (dated)): DES has a 56-bit key and can be broken today. What to do: Replace DES with AES-256-GCM and re-encrypt any stored data. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 2; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `HMAC-SHA-256` (`alg:hmac-sha-256:a26bc9d21ab4bf12`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle mac (function 85) @373493` |
| Source | observed |

- INFO `MAC-OK` (Information): HMAC with SHA-2 or SHA-3; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `PBKDF2` (`alg:pbkdf2:f094158c3dbd325a`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle ?anon_0_ (function 407) @418303; assets/index.android.bundle derive (function 88) @373637` |
| Source | observed |

- MEDIUM `WEAK-PBKDF-ITER` (Plan (dated)): PBKDF2 iteration count below the OWASP minimum for its hash (SHA-256 600 000, SHA-512 220 000, SHA-1 1 400 000). What to do: Raise the PBKDF2 iteration count to at least the OWASP minimum for the hash used, or move to Argon2id. CWE: `CWE-916`. Sources: OWASP Password Storage Cheat Sheet, PBKDF2 (read 2026-12-18); RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `Rabbit` (`alg:rabbit:411c2867089f073c`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle deep (function 1607) @700088` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Algorithms: `RC4` (`alg:rc4:c50ce1df6cd217f3`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle part (function 1606) @700039` |
| Source | observed |

- MEDIUM `WEAK-RC4` (Plan (dated)): RC4 has known biases and can be broken today. What to do: Replace RC4 with AES-256-GCM or ChaCha20-Poly1305. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 2; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `RSA-1024` (`alg:rsa-1024:b292c97846d0f39b`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | WEAK TODAY |
| Highest severity | HIGH |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle pair (function 408) @418362` |
| Source | observed |

- HIGH `WEAK-RSA-LT2048` (Fix before release): RSA key shorter than 2048 bits: weak today. Found at: `assets/index.android.bundle pair (function 408) @418362`. What to do: Use RSA keys of at least 2048 bits, and plan the move to ML-KEM or ML-DSA. CWE: `CWE-326`. Sources: NIST SP 800-131A Rev. 2; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. Found at: `assets/index.android.bundle pair (function 408) @418362`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED, CONFIG |
| Confidence | HIGH, MEDIUM |
| Evidence | `APK Signing Block v2 signer 1 @483348; APK Signing Block v3 signer 1 API 24-2147483647 @484809; assets/index.android.bundle function 1611 @700301` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @483348; APK Signing Block v3 signer 1 API 24-2147483647 @484809; assets/index.android.bundle function 1611 @700301`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-PKCS1-1.5` (`alg:rsa-pkcs1-1-5:12cb5ee87d18637b`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | WEAK TODAY |
| Highest severity | MEDIUM |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle function 1613 @700439; assets/index.android.bundle lock (function 1249) @650814; assets/index.android.bundle named (function 1250) @650881` |
| Source | observed |

- MEDIUM `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `assets/index.android.bundle function 1613 @700439; assets/index.android.bundle lock (function 1249) @650814; assets/index.android.bundle named (function 1250) @650881`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- MEDIUM `WEAK-RSA-PKCS1V15-ENC` (Plan (dated)): RSA encryption with PKCS\#1 v1.5 padding is open to padding-oracle attacks; NIST disallowed it after 2023. Found at: `assets/index.android.bundle function 1613 @700439; assets/index.android.bundle lock (function 1249) @650814; assets/index.android.bundle named (function 1250) @650881`. What to do: Use RSA-OAEP with SHA-256 for key transport now, and plan the move to ML-KEM. CWE: `CWE-780`. Sources: NIST SP 800-131A Rev. 2 §6 Table 5: PKCS1-v1\_5 padding disallowed after 2023; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `CBOMatic React Native demo` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `APK Signing Block v2 signer 1 @483348; APK Signing Block v2 signer 1, algorithm 0x0103 @483348; APK Signing Block v3 signer 1 API 24-2147483647 @484809 (+1 more)` |
| Source | observed |

- LOW `QV-RSA` (Depends on Android/Play): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @483348; APK Signing Block v2 signer 1, algorithm 0x0103 @483348; APK Signing Block v3 signer 1 API 24-2147483647 @484809 (+1 more)`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `SHA-256` (`alg:sha-256:93cc15dd4bec740c`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `assets/index.android.bundle hash (function 80) @373289` |
| Source | observed |

- INFO `HASH-OK` (Information): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Keys: `demo` (`keydef:demo:964af18ffc686bdb`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Status inherited from | `alg:aes-256:3079453204441955` |
| Highest severity | none |
| Owner | `CBOMatic React Native demo` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lcom/example/demo/reactnative/MainActivity;->seal(Ljava/lang/String;)[B @13` |
| Source | observed |

- No rule hits.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:16137d9d6c0ad654`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `CBOMatic React Native demo` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `APK Signing Block v2 signer 1 @483348; APK Signing Block v3 signer 1 API 24-2147483647 @484809` |
| Source | observed |

- No rule hits.

No Protocols found in analysed code (coverage: MINIMAL, 0.22% of code bytes).

### Certificates: `apk-signer:41d39f1caa8fea37` (`cert:android-debug:f5b5703cd3773efd`)

| Field | Value |
|---|---|
| Status | ACTION_REQUIRED |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | HIGH |
| Owner | `CBOMatic React Native demo` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `APK Signing Block v2 signer 1 @483348; APK Signing Block v3 signer 1 API 24-2147483647 @484809` |
| Source | observed |

- HIGH `CERT-DEBUG-SIGNER` (Fix before release): A release APK is signed with the Android debug certificate. What to do: Sign the release with your own release or upload key, never the debug key.

## Library capabilities (not evidence of use)

- Component note MEDIUM `JS-CRYPTOJS-PASSPHRASE` on `crypto-js`: crypto-js passphrase mode derives keys with MD5, one iteration. Check whether \`CryptoJS[.]AES[.]encrypt\` is called with a string key. What to do: Pass a random key (a WordArray) and an IV to CryptoJS[.]AES[.]encrypt instead of a passphrase string.

## Protector findings

No protector findings. These are kept out of the app's counts.

## Coverage

Coverage: MINIMAL (0.22% of code bytes analysed: 2320 of 1028524 bytes). Scan complete: yes.

This inventory is a lower bound.

| Signal | Affects | Detail |
|---|---|---|
| `CODE-SHARE` | MINIMAL | `0.22% of code bytes analysed (2320 of 1028524)` |
| `FRAMEWORK-RN` | MINIMAL | `React Native: JavaScript and Hermes code is not analysed, except calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode (1026204 code bytes, DEX 2320)` |
| `HERMES-NOT-FOLLOWED` | REDUCED | `1 use of crypto-js in the React Native code could not be followed. Algorithms used there can be missing from this list. File(s): assets/index.android.bundle` |
| `HERMES-NOT-FOLLOWED` | REDUCED | `2 uses of jsencrypt in the React Native code could not be followed. Algorithms used there can be missing from this list. File(s): assets/index.android.bundle` |
| `HERMES-NOT-FOLLOWED` | REDUCED | `3 uses of node-forge in the React Native code could not be followed. Algorithms used there can be missing from this list. File(s): assets/index.android.bundle` |

Not analysed:

- `Algorithm names, key sizes and other arguments are resolved from constants in the same method and from static fields. Wrapper methods that take the algorithm as a parameter, getters, enums and R8-outlined code may leave values runtime-determined.`
- `JavaScript and Hermes code (React Native) is not analysed, except calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode; for the rest only its strings are scanned.`
- `Native libraries (.so) other than framework code are not counted in the code-bytes share; only their strings are scanned.`
- `Not covered: reflection, string encryption, runtime-built names, WebView JavaScript call sites, Dart code, and JavaScript call sites, except calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode (of the rest only strings are scanned).`

- Algorithm names, key sizes and other arguments are resolved from constants in the same method and from static fields. Wrapper methods that take the algorithm as a parameter, getters, enums and R8-outlined code may leave values runtime-determined.
- Not covered: reflection, string encryption, runtime-built names, WebView JavaScript call sites, Dart code, and JavaScript call sites, except calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode (of the rest only strings are scanned).
- Native libraries (.so) other than framework code are not counted in the code-bytes share; only their strings are scanned.

| Analyzer | Code | Status | Files |
|---|---|---|---|
| `material` | `PEM-MALFORMED - a text block that should hold a key or certificate cannot be decoded` | SKIPPED | `assets/index.android.bundle` |

## Method and limits

Method and limits, text version 1.

- CBOMatic performs static analysis of the binary artefact (APK, `.apks` set or AAB). It does not run the app, does not decompile it to source and does not observe network traffic.
- Usage kinds: CALLED means the app's code calls a crypto API with this algorithm; CONFIG means a configuration file (for example the network security config) selects it; CAPABILITY means a library contains it, which is not evidence that the app uses it. Counts and tables cover CALLED and CONFIG only.
- Coverage states how much of the code was analysed (share of code bytes, with signals such as protectors, frameworks and code loaded at runtime). When coverage is not FULL, the inventory is a lower bound.
- Values that cannot be seen in the binary are marked with footnotes [F1] to [F7] in the CSV files; vendor statements from the supplement file are marked as declared.
- Quantum-vulnerability findings are not CVEs. Status and quantum status follow the rule pack named in the disclaimer and the evaluation date.
- This report is an inventory aid, not an audit opinion or a certification.

## Disclaimer

Generated by CBOMatic `0.1.0-dev` with rule pack `2027.01.0` on reproducible build, evaluated as of 2027-04-16, from static analysis of `demo-react-native.apk` (SHA-256 `82372a52e06a4aa49d314818331adcc9ed31a068bedf476392a2c744230449a1`). Coverage: MINIMAL (0.22% of code bytes analysed). Artefact role: `unknown`. Non-default options: none. This is an inventory aid, not an audit opinion or a certification. Field layout follows CERT-In Technical Guidelines on SBOM/QBOM/CBOM/AIBOM/HBOM v2.0, Table 9; CBOMatic is not affiliated with or endorsed by CERT-In, SBI or any bank. Fields marked 'declared' are the vendor's statements.

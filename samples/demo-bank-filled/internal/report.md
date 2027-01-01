> Coverage: REDUCED (99.88% of code bytes) · Confidential: contains security-sensitive information

# CBOMatic report: `dev.droidcbom.demobank` `0.1-demo` (1)
RSA in this file: 1 weak today, 0 weak but only stored in bundled code, 0 to check, 0 not determined, 4 fine today. 'Fine today' means RSA of 2048 bits or more where no rule found a weak padding or hash in use. A key size alone does not show the padding. A certificate's own SHA-1 or MD5 self-signature does not count: nothing relies on it. Such RSA needs a migration plan, not an urgent fix.


## Header

| Field | Value |
|---|---|
| Artefact | `demo-bank-r8-universal.apk` |
| SHA-256 | `149314f5616e2b953367a6b2ecc1c604aa913424b7631b90e7f485c65d7443c7` |
| Input kind | APK |
| Package | `dev.droidcbom.demobank` |
| Version | `0.1-demo` (1) |
| Evaluation date | 2027-01-01 |
| Generated on | reproducible build |
| Artefact role | `shipped` |
| Tool | CBOMatic `0.2.0` |
| Rule pack | `default 2027.01.0` (2027-01-01) |
| Pin-db date | 2026-12-19 |
| Scan complete | yes |
| Exit | 0 - OK: the scan finished and no check failed. |

Warnings:

- `CBM-W003 - not all of the app's code could be read, so this list is a lower bound: coverage REDUCED, 99.88% of code bytes analysed. See the Coverage section.`

## Summary


### Counts by status, quantum status and severity

Assets counted: 24 (CALLED/CONFIG only; protector findings are listed separately).

| Status | Assets |
|---|---|
| WEAK_NOW | 4 |
| ACTION_REQUIRED | 2 |
| QUANTUM_VULNERABLE | 14 |
| LEGACY | 1 |
| UNKNOWN | 0 |
| HYBRID | 0 |
| PQC | 0 |
| QUANTUM_RESISTANT | 3 |

| Quantum status | Assets |
|---|---|
| QUANTUM_VULNERABLE | 18 |
| QUANTUM_RESISTANT | 4 |
| PQC | 0 |
| HYBRID | 0 |
| UNKNOWN | 2 |

| Severity | Rule hits |
|---|---|
| CRITICAL | 1 |
| HIGH | 2 |
| MEDIUM | 4 |
| LOW | 9 |
| INFO | 4 |

### Fix before release

- CRITICAL `FIND-TRUST-ALL` on asset `TLS` (`proto:tls-platform:58233fadcd79dedf`): A TrustManager accepts every certificate, so anyone on the network can read and change the traffic.
- HIGH `FIND-HARDCODED-KEY` on asset `AES-128-bit-hardcoded-key` (`secret:aes-128-bit-hardcoded-key:ad802eecf9e4d350`): Hard-coded symmetric key: anyone with the APK can extract it. The key is low-entropy (guessable).
- HIGH `PIN-P256-PUBLIC-CA` on asset `Amazon Root CA 3` (`cert:amazon-root-ca-3:091340346321937f`): From 2027-03-15: The app pins (or trusts only) a public ECDSA P-256 CA key. Chrome stops trusting P-256 CA keys in chains that lead to a Chrome Root Store root from 2027-03-15, so public CAs are re-issuing under other keys. Google plans the same for Android's public CAs shortly after. When your server certificate is replaced, this pin will fail and the app will not connect.

### Plan (dated)

- MEDIUM `WEAK-AES-ECB` on asset `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`): AES in ECB mode leaks patterns of the plaintext.
- MEDIUM `PIN-NO-BACKUP` on asset `pinned key sha256/NqvDJlas…` (`pin:sha256-pin:021f3c918c0c6bbe`): The pin set has only one pin, so a key change on the server breaks the app.
- MEDIUM `QV-RSA` on asset `RSA-PKCS1-1.5-2048` (`alg:rsa-pkcs1-1-5-2048:7afe251fd5cc2ba7`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. Found at: `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @448`.
- MEDIUM `WEAK-RSA-PKCS1V15-ENC` on asset `RSA-PKCS1-1.5-2048` (`alg:rsa-pkcs1-1-5-2048:7afe251fd5cc2ba7`): RSA encryption with PKCS\#1 v1.5 padding is open to padding-oracle attacks; NIST disallowed it after 2023. Found at: `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @448`.
- LOW `QV-EC` on asset `EC-P-256` (`alg:ec-p-256:6fedd82cc8976d69`): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm).
- LOW `QV-RSA` on asset `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `assets/certs/demobank-root.der DER object #1 @0; classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @427; classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @433`.
- LOW `QV-RSA` on asset `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `assets/certs/demobank-root.der DER object #1 @0`.
- LOW `LEGACY-SHA1-OTHER` on asset `SHA-1` (`alg:sha-1:5af4f07de95bf363`): SHA-1 outside signatures and key derivation. Where it protects data, NIST calls it deprecated now and disallows it after 2030 (US federal reference).

### Depends on Android/Play or a library owner

- LOW `QV-RSA` (Depends on Android/Play) on asset `RSA-3072` (`alg:rsa-3072:3e464a8fd7553d14`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @2387988; APK Signing Block v3 signer 1 API 24-2147483647 @2390382`.
- LOW `QV-RSA` (Depends on Android/Play) on asset `RSA-PKCS1-1.5-SHA-256-3072` (`alg:rsa-pkcs1-1-5-sha-256-3072:0985c691467f6c08`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @2387988; APK Signing Block v2 signer 1, algorithm 0x0103 @2387988; APK Signing Block v2 signer 1, algorithm 0x0421 @2387988 (+3 more)`.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:12e60dd8db582584`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:5619b38eda3d9135`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:58233fadcd79dedf`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.

### Information

- INFO `SYM-OK` on asset `AES-256` (`alg:aes-256:3079453204441955`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SELF-SIG-INFO` on asset `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it. Found at: `assets/certs/demobank-root.der DER object #1 @0`.
- INFO `HASH-OK` on asset `SHA-256` (`alg:sha-256:93cc15dd4bec740c`): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed.

### Top 5 actions

1. CRITICAL `FIND-TRUST-ALL` on `TLS` (`proto:tls-platform:58233fadcd79dedf`): Remove the trust-all TrustManager and use the platform default, or pin your own keys in the Network Security Config.
2. HIGH `FIND-HARDCODED-KEY` on `AES-128-bit-hardcoded-key` (`secret:aes-128-bit-hardcoded-key:ad802eecf9e4d350`): Generate the key on the device in the Android Keystore, or fetch it from your server, and stop shipping it in the code.
3. HIGH `PIN-P256-PUBLIC-CA` on `Amazon Root CA 3` (`cert:amazon-root-ca-3:091340346321937f`): Pin your own key or the leaf with a backup pin, or pin a non-P-256 CA, and ship before the server changes.
4. MEDIUM `QV-RSA` on `RSA-PKCS1-1.5-2048` (`alg:rsa-pkcs1-1-5-2048:7afe251fd5cc2ba7`): Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Found at: `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @448`.
5. MEDIUM `WEAK-RSA-PKCS1V15-ENC` on `RSA-PKCS1-1.5-2048` (`alg:rsa-pkcs1-1-5-2048:7afe251fd5cc2ba7`): Use RSA-OAEP with SHA-256 for key transport now, and plan the move to ML-KEM. Found at: `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @448`.

### Dated deadlines

| Rule | Applies to | Deprecated | Disallowed | Jurisdiction |
|---|---|---|---|---|
| `LEGACY-SHA1-OTHER` | SHA-1 where it protects data, outside signatures | now | after 2030 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-EC` | EC key on P-224 or P-256 | now | after 2027 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA encryption with PKCS\#1 v1.5 padding |  | now | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA of 2048 bits or more, for signatures or OAEP | after 2028 | after 2032 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-TLS-KEX` | TLS key exchange, depends on the group agreed with the server | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |

These NIST dates bind US federal systems; for others they are a reference. They are for new signatures, new keys and newly protected data. Deprecated means still allowed, with some risk. NIST still allows checking old signatures, recovering old keys and reading old data (legacy use).

## Assets


### Algorithms: `AES-256` (`alg:aes-256:3079453204441955`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Ly;->d()Ljava/lang/String; @5; classes.dex Ly;->d()Ljava/lang/String; @55` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | MEDIUM |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @370` |
| Source | observed |

- MEDIUM `WEAK-AES-ECB` (Plan (dated)): AES in ECB mode leaks patterns of the plaintext. What to do: Use AES-GCM with a fresh random IV for every encryption. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 3 initial public draft (Oct 2024) §2.2 Table 2: ECB disallowed for data encryption; NIST SP 800-38A; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `EC-P-256` (`alg:ec-p-256:6fedd82cc8976d69`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `assets/www/app.js PEM PUBLIC KEY #1; classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @26` |
| Source | observed |

- LOW `QV-EC` (Plan (dated)): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm). What to do: Find out what this EC key is used for and plan a move to ML-DSA or ML-KEM (or a hybrid), with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CALLED, CONFIG |
| Confidence | HIGH |
| Evidence | `assets/certs/demobank-root.der DER object #1 @0; classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @427; classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @433` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `assets/certs/demobank-root.der DER object #1 @0; classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @427; classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @433`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-3072` (`alg:rsa-3072:3e464a8fd7553d14`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `APK Signing Block v2 signer 1 @2387988; APK Signing Block v3 signer 1 API 24-2147483647 @2390382` |
| Source | observed |

- LOW `QV-RSA` (Depends on Android/Play): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @2387988; APK Signing Block v3 signer 1 API 24-2147483647 @2390382`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-PKCS1-1.5-2048` (`alg:rsa-pkcs1-1-5-2048:7afe251fd5cc2ba7`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | WEAK TODAY |
| Highest severity | MEDIUM |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @448` |
| Source | observed |

- MEDIUM `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. Found at: `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @448`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- MEDIUM `WEAK-RSA-PKCS1V15-ENC` (Plan (dated)): RSA encryption with PKCS\#1 v1.5 padding is open to padding-oracle attacks; NIST disallowed it after 2023. Found at: `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @448`. What to do: Use RSA-OAEP with SHA-256 for key transport now, and plan the move to ML-KEM. CWE: `CWE-780`. Sources: NIST SP 800-131A Rev. 2 §6 Table 5: PKCS1-v1\_5 padding disallowed after 2023; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `assets/certs/demobank-root.der DER object #1 @0` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `assets/certs/demobank-root.der DER object #1 @0`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- INFO `SELF-SIG-INFO` (Information): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it. Found at: `assets/certs/demobank-root.der DER object #1 @0`. What to do: No action needed.

### Algorithms: `RSA-PKCS1-1.5-SHA-256-3072` (`alg:rsa-pkcs1-1-5-sha-256-3072:0985c691467f6c08`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `APK Signing Block v2 signer 1 @2387988; APK Signing Block v2 signer 1, algorithm 0x0103 @2387988; APK Signing Block v2 signer 1, algorithm 0x0421 @2387988 (+3 more)` |
| Source | observed |

- LOW `QV-RSA` (Depends on Android/Play): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @2387988; APK Signing Block v2 signer 1, algorithm 0x0103 @2387988; APK Signing Block v2 signer 1, algorithm 0x0421 @2387988 (+3 more)`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `SHA-1` (`alg:sha-1:5af4f07de95bf363`)

| Field | Value |
|---|---|
| Status | LEGACY |
| Quantum status | UNKNOWN |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lt0;->a(Ljava/lang/String;Lx2;)V @329` |
| Source | observed |

- LOW `LEGACY-SHA1-OTHER` (Plan (dated)): SHA-1 outside signatures and key derivation. Where it protects data, NIST calls it deprecated now and disallows it after 2030 (US federal reference). What to do: Check that this use does not need collision resistance, and plan a move to SHA-256, before the end of 2030 where it protects data (US federal reference). CWE: `CWE-328`. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; NIST IR 8547 (final, Oct 2026); NIST SP 800-131A Rev. 2 §9.

### Algorithms: `SHA-256` (`alg:sha-256:93cc15dd4bec740c`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lg0;->e(Ljava/security/cert/X509Certificate;)Ljava/lang/String; @29; classes.dex Lt0;->a(Ljava/lang/String;Lx2;)V @264` |
| Source | observed |

- INFO `HASH-OK` (Information): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Keys: `AES-128-bit-hardcoded-key` (`secret:aes-128-bit-hardcoded-key:ad802eecf9e4d350`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | HIGH |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @380` |
| Source | observed+declared |

- HIGH `FIND-HARDCODED-KEY` (Fix before release): Hard-coded symmetric key: anyone with the APK can extract it. The key is low-entropy (guessable). What to do: Generate the key on the device in the Android Keystore, or fetch it from your server, and stop shipping it in the code. CWE: `CWE-321`. Sources: OWASP MASVS-CRYPTO.

### Keys: `demobank_auth` (`keydef:demobank-auth:eea68886cbaa9260`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Status inherited from | `alg:aes-256:3079453204441955` |
| Highest severity | none |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Ly;->d()Ljava/lang/String; @5` |
| Source | observed |

- No rule hits.

### Keys: `EC-256-public-key` (`key:ec-256-public-key:b1cf5a91434bc5b1`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-256:6fedd82cc8976d69` |
| Highest severity | none |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @26` |
| Source | observed+declared |

- No rule hits.

### Keys: `EC-256-public-key` (`key:ec-256-public-key:e47d1c3426a52d03`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-256:6fedd82cc8976d69` |
| Highest severity | none |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `assets/www/app.js PEM PUBLIC KEY #1` |
| Source | observed+declared |

- No rule hits.

### Keys: `pinned key sha256/NqvDJlas…` (`pin:sha256-pin:021f3c918c0c6bbe`)

| Field | Value |
|---|---|
| Status | ACTION_REQUIRED |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | MEDIUM |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @26` |
| Source | observed |

- MEDIUM `PIN-NO-BACKUP` (Plan (dated)): The pin set has only one pin, so a key change on the server breaks the app. What to do: Add at least one backup pin for a key that is not in use yet. Sources: hxxps://developer[.]android[.]com/privacy-and-security/security-config; CA/Browser Forum ballot SC-081.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:9540a97ae3bc1b3b`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @433` |
| Source | observed+declared |

- No rule hits.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:eb6f62be5e8d0945`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `assets/certs/demobank-root.der DER object #1 @0` |
| Source | observed+declared |

- No rule hits.

### Keys: `RSA-3072-public-key` (`key:rsa-3072-public-key:3529a6cb90282da4`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-3072:3e464a8fd7553d14` |
| Highest severity | none |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `APK Signing Block v2 signer 1 @2387988; APK Signing Block v3 signer 1 API 24-2147483647 @2390382` |
| Source | observed+declared |

- No rule hits.

### Protocols: `TLS` (`proto:tls-platform:12e60dd8db582584`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `classes.dex Lp1;->a(Ljavax/net/ssl/SSLSocket;)Lo1; @216` |
| Source | observed |

- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Protocols: `TLS` (`proto:tls-platform:5619b38eda3d9135`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `classes.dex Lp1;->a(Ljavax/net/ssl/SSLSocket;)Lo1; @227` |
| Source | observed |

- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Protocols: `TLS` (`proto:tls-platform:58233fadcd79dedf`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | CRITICAL |
| Owner | `droidcbom demo bank (test fixture)`, `unattributed` |
| Usage | CALLED, CONFIG |
| Confidence | HIGH |
| Evidence | `AndroidManifest.xml application; classes.dex Ld6;->k()Ljavax/net/ssl/SSLContext; @4; classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @65 (+4 more)` |
| Source | observed |

- CRITICAL `FIND-TRUST-ALL` (Fix before release): A TrustManager accepts every certificate, so anyone on the network can read and change the traffic. What to do: Remove the trust-all TrustManager and use the platform default, or pin your own keys in the Network Security Config. CWE: `CWE-295`. Sources: OWASP MASVS-NETWORK; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Certificates: `Amazon Root CA 3` (`cert:amazon-root-ca-3:091340346321937f`)

| Field | Value |
|---|---|
| Status | ACTION_REQUIRED |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | HIGH |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `classes.dex Ldev/droidcbom/demobank/MainActivity;->onCreate(Landroid/os/Bundle;)V @26` |
| Source | observed |

- HIGH `PIN-P256-PUBLIC-CA` (Fix before release): From 2027-03-15: The app pins (or trusts only) a public ECDSA P-256 CA key. Chrome stops trusting P-256 CA keys in chains that lead to a Chrome Root Store root from 2027-03-15, so public CAs are re-issuing under other keys. Google plans the same for Android's public CAs shortly after. When your server certificate is replaced, this pin will fail and the app will not connect. What to do: Pin your own key or the leaf with a backup pin, or pin a non-P-256 CA, and ship before the server changes. CWE: `CWE-295`. Sources: hxxps://blog[.]google/security/keeping-https-connections-safe-in-chrome/; hxxps://blog[.]google/security/post-quantum-security-on-android/; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era.

### Certificates: `apk-signer:497aa10143a3c4ee` (`cert:droidcbom-zoo-release-test-key:43d8eb947a97abd9`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-3072:3e464a8fd7553d14` |
| Highest severity | none |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `APK Signing Block v2 signer 1 @2387988; APK Signing Block v3 signer 1 API 24-2147483647 @2390382` |
| Source | observed |

- No rule hits.

### Certificates: `droidcbom demo bank test root` (`cert:droidcbom-demo-bank-test-root:b46992cb3f3df8ae`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `droidcbom demo bank (test fixture)` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `assets/certs/demobank-root.der DER object #1 @0` |
| Source | observed |

- No rule hits.

## Library capabilities (not evidence of use)

None found.

## Protector findings

No protector findings. These are kept out of the app's counts.

## Coverage

Coverage: REDUCED (99.88% of code bytes analysed: 364024 of 364446 bytes). Scan complete: yes.

This inventory is a lower bound.

| Signal | Affects | Detail |
|---|---|---|
| `CODE-SHARE` | note | `99.88% of code bytes analysed (364024 of 364446)` |
| `OBF-REFLECTION` | REDUCED | `35 reflection call sites in 1228 methods` |

Not analysed:

- `Algorithm names, key sizes and other arguments are resolved from constants in the same method and from static fields. Wrapper methods that take the algorithm as a parameter, getters, enums and R8-outlined code may leave values runtime-determined.`
- `Native libraries (.so) other than framework code are not counted in the code-bytes share; only their strings are scanned.`
- `Not covered: reflection, string encryption, runtime-built names, WebView JavaScript call sites, Dart code, and JavaScript call sites, except calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode (of the rest only strings are scanned).`

- Algorithm names, key sizes and other arguments are resolved from constants in the same method and from static fields. Wrapper methods that take the algorithm as a parameter, getters, enums and R8-outlined code may leave values runtime-determined.
- Not covered: reflection, string encryption, runtime-built names, WebView JavaScript call sites, Dart code, and JavaScript call sites, except calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode (of the rest only strings are scanned).
- Native libraries (.so) other than framework code are not counted in the code-bytes share; only their strings are scanned.

Analyzer failures: none.

## Method and limits

Method and limits, text version 1.

- CBOMatic performs static analysis of the binary artefact (APK, `.apks` set or AAB). It does not run the app, does not decompile it to source and does not observe network traffic.
- Usage kinds: CALLED means the app's code calls a crypto API with this algorithm; CONFIG means a configuration file (for example the network security config) selects it; CAPABILITY means a library contains it, which is not evidence that the app uses it. Counts and tables cover CALLED and CONFIG only.
- Coverage states how much of the code was analysed (share of code bytes, with signals such as protectors, frameworks and code loaded at runtime). When coverage is not FULL, the inventory is a lower bound.
- Values that cannot be seen in the binary are marked with footnotes [F1] to [F7] in the CSV files; vendor statements from the supplement file are marked as declared.
- Quantum-vulnerability findings are not CVEs. Status and quantum status follow the rule pack named in the disclaimer and the evaluation date.
- This report is an inventory aid, not an audit opinion or a certification.

## Disclaimer

Generated by CBOMatic `0.2.0` with rule pack `2027.01.0` on reproducible build, evaluated as of 2027-01-01, from static analysis of `demo-bank-r8-universal.apk` (SHA-256 `149314f5616e2b953367a6b2ecc1c604aa913424b7631b90e7f485c65d7443c7`). Coverage: REDUCED (99.88% of code bytes analysed). Artefact role: `shipped`. Non-default options: none. This is an inventory aid, not an audit opinion or a certification. Field layout follows CERT-In Technical Guidelines on SBOM/QBOM/CBOM/AIBOM/HBOM v2.0, Table 9; CBOMatic is not affiliated with or endorsed by CERT-In, SBI or any bank. Fields marked 'declared' are the vendor's statements.

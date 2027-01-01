> Coverage: MINIMAL (16.57% of code bytes) · Confidential: contains security-sensitive information

# CBOMatic report: `chat.fluffy.fluffychat` `2.11.6` (3580)
RSA in this file: 0 weak today, 0 weak but only stored in bundled code, 0 to check, 2 not determined, 5 fine today. 'Fine today' means RSA of 2048 bits or more where no rule found a weak padding or hash in use. A key size alone does not show the padding. A certificate's own SHA-1 or MD5 self-signature does not count: nothing relies on it. Such RSA needs a migration plan, not an urgent fix.


## Header

| Field | Value |
|---|---|
| Artefact | `chat.fluffy.fluffychat_3580.apk` |
| SHA-256 | `d784396550127c1acaf7813aacc2b96f15cd7af5fbb4d7edc2f709da5e669b3d` |
| Input kind | APK |
| Package | `chat.fluffy.fluffychat` |
| Version | `2.11.6` (3580) |
| Evaluation date | 2027-01-01 |
| Generated on | reproducible build |
| Artefact role | `unknown` |
| Tool | CBOMatic `0.2.0` |
| Rule pack | `default 2027.01.0` (2027-01-01) |
| Pin-db date | 2026-12-19 |
| Scan complete | yes |
| Exit | 5 - coverage too low: the scanner could read too little of the app's code to trust the result (MINIMAL). Results are incomplete; see Coverage. `COVERAGE_MINIMAL` |

- Flutter app: Dart code is not analysed by CBOMatic. The CBOM lists what DEX, native strings, NSC, signing and files show. Exit 5 (coverage too low) is the default for MINIMAL coverage; use `--fail-on-coverage none` in CI once you have read the coverage section.

Warnings:

- ``CBM-W003 - not all of the app's code could be read, so this list is a lower bound: Flutter app: Dart code is not analysed by CBOMatic. The CBOM lists what DEX, native strings, NSC, signing and files show. Exit 5 (coverage too low) is the default for MINIMAL coverage; use `--fail-on-coverage none` in CI once you have read the coverage section. See the Coverage section.``

## Summary


### Counts by status, quantum status and severity

Assets counted: 82 (CALLED/CONFIG only; protector findings are listed separately).

| Status | Assets |
|---|---|
| WEAK_NOW | 0 |
| ACTION_REQUIRED | 0 |
| QUANTUM_VULNERABLE | 64 |
| LEGACY | 1 |
| UNKNOWN | 8 |
| HYBRID | 0 |
| PQC | 0 |
| QUANTUM_RESISTANT | 9 |

| Quantum status | Assets |
|---|---|
| QUANTUM_VULNERABLE | 64 |
| QUANTUM_RESISTANT | 9 |
| PQC | 0 |
| HYBRID | 0 |
| UNKNOWN | 9 |

| Severity | Rule hits |
|---|---|
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 1 |
| LOW | 15 |
| INFO | 17 |

### Fix before release

None.

### Plan (dated)

- MEDIUM `QV-RSA` on asset `RSA-OAEP` (`alg:rsa-oaep:6162d31445252c29`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `classes.dex Lua0;->f(Ljava/security/Key;)[B @30; classes.dex Lua0;->y([B)Ljava/security/Key; @30`.
- LOW `QV-EC` on asset `EC` (`alg:ec:36ff3f655c9d253b`): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm).
- LOW `QV-EC` on asset `EC-P-256` (`alg:ec-p-256:6fedd82cc8976d69`): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm).
- LOW `QV-EC` on asset `EC-P-384` (`alg:ec-p-384:e0af885185ef65d9`): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm).
- LOW `QV-ECDSA` on asset `ECDSA-P-256-SHA-256` (`alg:ecdsa-p-256-sha-256:a7bba9e278259919`): ECDSA can be broken by a large quantum computer (Shor's algorithm).
- LOW `QV-ECDSA` on asset `ECDSA-P-384-SHA-384` (`alg:ecdsa-p-384-sha-384:5e1a216375769e4b`): ECDSA can be broken by a large quantum computer (Shor's algorithm).
- LOW `LEGACY-MD5-OTHER` on asset `MD5` (`alg:md5:1282fea507fd8281`): MD5 outside signatures and key derivation; acceptable only where collision resistance is not needed.
- LOW `QV-RSA` on asset `RSA` (`alg:rsa:04041aa7bd43230c`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `classes.dex Lua0;-><init>(Landroid/content/Context;Lkl0;)V @86; classes.dex Lua0;->g0(Ljava/util/Calendar;Ljava/util/Calendar;)Landroid/security/keystore/KeyGenParameterSpec; @7`.
- LOW `QV-RSA` on asset `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @198389780; APK Signing Block v3 signer 1 API 24-2147483647 @198391322; META-INF/815B2BF7.RSA v1 signer (+20 more)`.
- LOW `QV-RSA` on asset `RSA-4096` (`alg:rsa-4096:74ef03ebd349319c`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355 (+28 more)`.
- LOW `QV-RSA` on asset `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @198389780; APK Signing Block v2 signer 1, algorithm 0x0103 @198389780; APK Signing Block v3 signer 1 API 24-2147483647 @198391322 (+23 more)`.
- LOW `QV-RSA` on asset `RSA-PKCS1-1.5-SHA-256-4096` (`alg:rsa-pkcs1-1-5-sha-256-4096:a996ee4257e4c856`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @601793; lib/armeabi-v7a/libapp.so PEM CERTIFICATE #2 @0 (+4 more)`.
- LOW `QV-RSA` on asset `RSA-PKCS1-1.5-SHA-384-4096` (`alg:rsa-pkcs1-1-5-sha-384-4096:8609a997f81a1534`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355; lib/arm64-v8a/libjingle_peerconnection_so.so DER @591257 (+21 more)`.

### Depends on Android/Play or a library owner

- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:12e60dd8db582584`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:5619b38eda3d9135`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:58233fadcd79dedf`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.

### Information

- INFO `SYM-OK` on asset `AES` (`alg:aes:0c70a96da5607a80`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-128` (`alg:aes-128:b5aa34ec0f637998`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-256` (`alg:aes-256:3079453204441955`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-CBC` (`alg:aes-cbc:bdb509939c0d4c69`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-GCM` (`alg:aes-gcm:908f024c75c58b64`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SELF-SIG-INFO` on asset `ECDSA-P-256-SHA-256` (`alg:ecdsa-p-256-sha-256:a7bba9e278259919`): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it.
- INFO `SELF-SIG-INFO` on asset `ECDSA-P-384-SHA-384` (`alg:ecdsa-p-384-sha-384:5e1a216375769e4b`): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it.
- INFO `MAC-OK` on asset `HMAC-SHA-256` (`alg:hmac-sha-256:a26bc9d21ab4bf12`): HMAC with SHA-2 or SHA-3; no quantum action needed.
- INFO `SELF-SIG-INFO` on asset `RSA-PKCS1-1.5-SHA-256-4096` (`alg:rsa-pkcs1-1-5-sha-256-4096:a996ee4257e4c856`): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it. Found at: `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @601793; lib/armeabi-v7a/libapp.so PEM CERTIFICATE #2 @0 (+4 more)`.
- INFO `SELF-SIG-INFO` on asset `RSA-PKCS1-1.5-SHA-384-4096` (`alg:rsa-pkcs1-1-5-sha-384-4096:8609a997f81a1534`): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it. Found at: `lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355; lib/arm64-v8a/libjingle_peerconnection_so.so DER @591257 (+21 more)`.
- INFO `UNKNOWN-ALG` on asset `runtime` (`alg:runtime:33a59ce1ad5a152c`): Algorithm not classified by any rule.
- INFO `UNKNOWN-ALG` on asset `runtime` (`alg:runtime:9e4d104d9e023cb1`): Algorithm not classified by any rule.
- INFO `UNKNOWN-ALG` on asset `runtime` (`alg:runtime:a0051ddd66b4ee2a`): Algorithm not classified by any rule.
- INFO `UNKNOWN-ALG` on asset `runtime` (`alg:runtime:cd06e3c414f283bc`): Algorithm not classified by any rule.
- INFO `UNKNOWN-ALG` on asset `runtime` (`alg:runtime:d95a1d62ff9b074a`): Algorithm not classified by any rule.
- INFO `HASH-OK` on asset `SHA-256` (`alg:sha-256:93cc15dd4bec740c`): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed.
- INFO `UNKNOWN-ALG` on asset `X.509` (`alg:x-509:1f71ff5c34721523`): Algorithm not classified by any rule.

### Top 5 actions

1. MEDIUM `QV-RSA` on `RSA-OAEP` (`alg:rsa-oaep:6162d31445252c29`): Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Found at: `classes.dex Lua0;->f(Ljava/security/Key;)[B @30; classes.dex Lua0;->y([B)Ljava/security/Key; @30`.
2. LOW `QV-TLS-KEX` on `TLS` (`proto:tls-platform:12e60dd8db582584`): Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date.
3. LOW `QV-TLS-KEX` on `TLS` (`proto:tls-platform:5619b38eda3d9135`): Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date.
4. LOW `QV-TLS-KEX` on `TLS` (`proto:tls-platform:58233fadcd79dedf`): Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date.
5. LOW `QV-EC` on `EC` (`alg:ec:36ff3f655c9d253b`): Find out what this EC key is used for and plan a move to ML-DSA or ML-KEM (or a hybrid), with a date.

### Dated deadlines

| Rule | Applies to | Deprecated | Disallowed | Jurisdiction |
|---|---|---|---|---|
| `QV-EC` | EC key on P-224 or P-256 | now | after 2027 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-EC` | EC key on P-384 or P-521 | after 2028 | after 2032 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-EC` | EC key, curve not known or not covered here; P-256 and P-384 have different dates | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-ECDSA` | ECDSA on P-224 or P-256 | now | after 2027 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-ECDSA` | ECDSA on P-384 or P-521 | after 2028 | after 2032 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA of 2048 bits or more, for signatures or OAEP | after 2028 | after 2032 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA, key size not known | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-TLS-KEX` | TLS key exchange, depends on the group agreed with the server | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |

These NIST dates bind US federal systems; for others they are a reference. They are for new signatures, new keys and newly protected data. Deprecated means still allowed, with some risk. NIST still allows checking old signatures, recovering old keys and reading old data (legacy use).

## Assets

"Only stored in library or native files" (usage CONTAINED) means: found only in library or native files. The scan does not show whether the app uses it. A native file can be the vendor's own code.

### Algorithms: `AES` (`alg:aes:0c70a96da5607a80`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lbe2;-><init>(Landroid/content/Context;Ljavax/crypto/Cipher;Lkl0;)V @53; classes.dex Lm5;->j(Lyz;)J @14; classes.dex Loy;->s(Ljava/lang/String;[B)[B @327 (+2 more)` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-128` (`alg:aes-128:b5aa34ec0f637998`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lbe2;-><init>(Landroid/content/Context;Lv21;Lkl0;)V @67; classes.dex Ljt1;->k()Ljavax/crypto/SecretKey; @37; classes.dex Ljt1;->k()Ljavax/crypto/SecretKey; @44` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-256` (`alg:aes-256:3079453204441955`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lbe2;-><init>(Landroid/content/Context;Ljavax/crypto/Cipher;Lkl0;)V @66; classes.dex Lx21;->b()V @6; classes.dex Lx21;->b()V @64 (+1 more)` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-CBC` (`alg:aes-cbc:bdb509939c0d4c69`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lm5;->j(Lyz;)J @4; classes.dex Lzg;->j()Lzv0; @47` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-GCM` (`alg:aes-gcm:908f024c75c58b64`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lbe2;-><init>(Landroid/content/Context;Ljavax/crypto/Cipher;Lkl0;)V @24; classes.dex Lbe2;-><init>(Landroid/content/Context;Ljavax/crypto/Cipher;Lkl0;)V @90; classes.dex Lbe2;-><init>(Landroid/content/Context;Lv21;Lkl0;)V @37 (+5 more)` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `EC` (`alg:ec:36ff3f655c9d253b`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Ljt1;->l()Ljt1; @60; classes.dex Ljt1;->l()Ljt1; @115; classes.dex Loy;->s(Ljava/lang/String;[B)[B @158` |
| Source | observed |

- LOW `QV-EC` (Plan (dated)): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm). What to do: Find out what this EC key is used for and plan a move to ML-DSA or ML-KEM (or a hybrid), with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `EC-P-256` (`alg:ec-p-256:6fedd82cc8976d69`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `libjingle_peerconnection_so.so`, `unattributed` |
| Usage | CALLED, CONFIG |
| Confidence | HIGH, MEDIUM |
| Evidence | `classes.dex Ljy;->b()Ljava/lang/Object; @196; lib/arm64-v8a/libjingle_peerconnection_so.so DER @587776; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @741900 (+2 more)` |
| Source | observed |

- LOW `QV-EC` (Plan (dated)): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm). What to do: Find out what this EC key is used for and plan a move to ML-DSA or ML-KEM (or a hybrid), with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `EC-P-384` (`alg:ec-p-384:e0af885185ef65d9`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `Flutter (libapp.so)`, `libjingle_peerconnection_so.so` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libapp.so PEM CERTIFICATE #1 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @586726; lib/arm64-v8a/libjingle_peerconnection_so.so DER @587251 (+32 more)` |
| Source | observed |

- LOW `QV-EC` (Plan (dated)): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm). What to do: Find out what this EC key is used for and plan a move to ML-DSA or ML-KEM (or a hybrid), with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `ECDSA-P-256-SHA-256` (`alg:ecdsa-p-256-sha-256:a7bba9e278259919`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @587776; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @741900; lib/x86/libjingle_peerconnection_so.so DER @557208 (+1 more)` |
| Source | observed |

- LOW `QV-ECDSA` (Plan (dated)): ECDSA can be broken by a large quantum computer (Shor's algorithm). What to do: Plan a move from ECDSA to ML-DSA (or a composite ML-DSA signature), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- INFO `SELF-SIG-INFO` (Information): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it. What to do: No action needed.

### Algorithms: `ECDSA-P-384-SHA-384` (`alg:ecdsa-p-384-sha-384:5e1a216375769e4b`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `Flutter (libapp.so)`, `libjingle_peerconnection_so.so` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libapp.so PEM CERTIFICATE #1 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @586726; lib/arm64-v8a/libjingle_peerconnection_so.so DER @587251 (+32 more)` |
| Source | observed |

- LOW `QV-ECDSA` (Plan (dated)): ECDSA can be broken by a large quantum computer (Shor's algorithm). What to do: Plan a move from ECDSA to ML-DSA (or a composite ML-DSA signature), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- INFO `SELF-SIG-INFO` (Information): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it. What to do: No action needed.

### Algorithms: `GCM` (`alg:gcm:e083466f392f54ee`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | none |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lbe2;->a([B)[B @22; classes.dex Lbe2;->a([B)[B @54; classes.dex Lbe2;->c([B)[B @24 (+1 more)` |
| Source | observed |

- No rule hits.

### Algorithms: `HMAC-SHA-256` (`alg:hmac-sha-256:a26bc9d21ab4bf12`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Ljn1;->l([B[B[BI)[B @28; classes.dex Ljn1;->l([B[B[BI)[B @43; classes.dex Ljn1;->l([B[B[BI)[B @57` |
| Source | observed |

- INFO `MAC-OK` (Information): HMAC with SHA-2 or SHA-3; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `MD5` (`alg:md5:1282fea507fd8281`)

| Field | Value |
|---|---|
| Status | LEGACY |
| Quantum status | UNKNOWN |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lao;->d(Lj6;Landroid/net/Uri;I)Ljava/lang/String; @30` |
| Source | observed |

- LOW `LEGACY-MD5-OTHER` (Plan (dated)): MD5 outside signatures and key derivation; acceptable only where collision resistance is not needed. What to do: Check that this use does not need collision resistance, and plan a move to SHA-256. CWE: `CWE-328`. Sources: NIST IR 8547 (final, Oct 2026).

### Algorithms: `RSA` (`alg:rsa:04041aa7bd43230c`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | NOT DETERMINED: key size |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH, MEDIUM |
| Evidence | `classes.dex Lua0;-><init>(Landroid/content/Context;Lkl0;)V @86; classes.dex Lua0;->g0(Ljava/util/Calendar;Ljava/util/Calendar;)Landroid/security/keystore/KeyGenParameterSpec; @7` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `classes.dex Lua0;-><init>(Landroid/content/Context;Lkl0;)V @86; classes.dex Lua0;->g0(Ljava/util/Calendar;Ljava/util/Calendar;)Landroid/security/keystore/KeyGenParameterSpec; @7`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `FluffyChat`, `libjingle_peerconnection_so.so` |
| Usage | CONFIG |
| Confidence | HIGH, MEDIUM |
| Evidence | `APK Signing Block v2 signer 1 @198389780; APK Signing Block v3 signer 1 API 24-2147483647 @198391322; META-INF/815B2BF7.RSA v1 signer (+20 more)` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @198389780; APK Signing Block v3 signer 1 API 24-2147483647 @198391322; META-INF/815B2BF7.RSA v1 signer (+20 more)`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-4096` (`alg:rsa-4096:74ef03ebd349319c`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `Flutter (libapp.so)`, `libjingle_peerconnection_so.so` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355 (+28 more)` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355 (+28 more)`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-OAEP` (`alg:rsa-oaep:6162d31445252c29`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | NOT DETERMINED: key size |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lua0;->f(Ljava/security/Key;)[B @30; classes.dex Lua0;->y([B)Ljava/security/Key; @30` |
| Source | observed |

- MEDIUM `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `classes.dex Lua0;->f(Ljava/security/Key;)[B @30; classes.dex Lua0;->y([B)Ljava/security/Key; @30`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `FluffyChat`, `libjingle_peerconnection_so.so` |
| Usage | CONFIG |
| Confidence | HIGH, MEDIUM |
| Evidence | `APK Signing Block v2 signer 1 @198389780; APK Signing Block v2 signer 1, algorithm 0x0103 @198389780; APK Signing Block v3 signer 1 API 24-2147483647 @198391322 (+23 more)` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `APK Signing Block v2 signer 1 @198389780; APK Signing Block v2 signer 1, algorithm 0x0103 @198389780; APK Signing Block v3 signer 1 API 24-2147483647 @198391322 (+23 more)`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-PKCS1-1.5-SHA-256-4096` (`alg:rsa-pkcs1-1-5-sha-256-4096:a996ee4257e4c856`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `Flutter (libapp.so)`, `libjingle_peerconnection_so.so` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @601793; lib/armeabi-v7a/libapp.so PEM CERTIFICATE #2 @0 (+4 more)` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @601793; lib/armeabi-v7a/libapp.so PEM CERTIFICATE #2 @0 (+4 more)`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- INFO `SELF-SIG-INFO` (Information): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it. Found at: `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/arm64-v8a/libjingle_peerconnection_so.so DER @601793; lib/armeabi-v7a/libapp.so PEM CERTIFICATE #2 @0 (+4 more)`. What to do: No action needed.

### Algorithms: `RSA-PKCS1-1.5-SHA-384-4096` (`alg:rsa-pkcs1-1-5-sha-384-4096:8609a997f81a1534`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355; lib/arm64-v8a/libjingle_peerconnection_so.so DER @591257 (+21 more)` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355; lib/arm64-v8a/libjingle_peerconnection_so.so DER @591257 (+21 more)`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- INFO `SELF-SIG-INFO` (Information): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it. Found at: `lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355; lib/arm64-v8a/libjingle_peerconnection_so.so DER @591257 (+21 more)`. What to do: No action needed.

### Algorithms: `runtime` (`alg:runtime:33a59ce1ad5a152c`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `classes.dex Lgc0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @2; classes.dex Lgc0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @7` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Algorithms: `runtime` (`alg:runtime:9e4d104d9e023cb1`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `classes.dex Lic0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @2; classes.dex Lic0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @7` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Algorithms: `runtime` (`alg:runtime:a0051ddd66b4ee2a`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `classes.dex Ldc0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @2; classes.dex Ldc0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @7` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Algorithms: `runtime` (`alg:runtime:cd06e3c414f283bc`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `classes.dex Lhc0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @2; classes.dex Lhc0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @7; classes.dex Lim;->d(Ljava/lang/String;)Lim; @0 (+1 more)` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Algorithms: `runtime` (`alg:runtime:d95a1d62ff9b074a`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `classes.dex Lcc0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @2; classes.dex Lcc0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @7; classes.dex Lec0;->a(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object; @2 (+5 more)` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Algorithms: `SHA-256` (`alg:sha-256:93cc15dd4bec740c`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lsn1;->b([B)Ljava/lang/String; @2` |
| Source | observed |

- INFO `HASH-OK` (Information): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `X.509` (`alg:x-509:1f71ff5c34721523`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `classes.dex Lmm;->a(Lgw1;)Ljava/util/List; @58` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Keys: `anon` (`keydef:anon:3d6d69b7a6e26ebd`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa:04041aa7bd43230c` |
| Highest severity | none |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | MEDIUM |
| Evidence | `classes.dex Lua0;->g0(Ljava/util/Calendar;Ljava/util/Calendar;)Landroid/security/keystore/KeyGenParameterSpec; @7` |
| Source | observed |

- No rule hits.

### Keys: `anon` (`keydef:anon:d726ca47392f8b03`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Status inherited from | `alg:runtime:d95a1d62ff9b074a` |
| Highest severity | none |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `classes.dex Lfx;->b(Ljava/lang/String;I)Landroid/security/keystore/KeyGenParameterSpec$Builder; @2` |
| Source | observed |

- No rule hits.

### Keys: `anon` (`keydef:anon:fe91ae96a3e960cc`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Status inherited from | `alg:aes-256:3079453204441955` |
| Highest severity | none |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Lx21;->b()V @64; classes.dex Lx21;->b()V @200` |
| Source | observed |

- No rule hits.

### Keys: `EC-256-public-key` (`key:ec-256-public-key:4f588f25ea3d14d1`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-256:6fedd82cc8976d69` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @587776; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @741900; lib/x86/libjingle_peerconnection_so.so DER @557208 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:11907ccad6a1a61c`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @597475; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @751599; lib/x86/libjingle_peerconnection_so.so DER @566907 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:136c09ece7e17df4`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @590678; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @744802; lib/x86/libjingle_peerconnection_so.so DER @560110 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:34d1dfda87d0fb5e`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `Flutter (libapp.so)` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libapp.so PEM CERTIFICATE #1 @0; lib/armeabi-v7a/libapp.so PEM CERTIFICATE #1 @0; lib/x86_64/libapp.so PEM CERTIFICATE #1 @0` |
| Source | observed |

- No rule hits.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:646653da5aa71275`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @599628; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @753752; lib/x86/libjingle_peerconnection_so.so DER @569060 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:71535f4efceb75b3`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @587251; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @741375; lib/x86/libjingle_peerconnection_so.so DER @556683 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:763b47c04e80bd08`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @589178; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @743302; lib/x86/libjingle_peerconnection_so.so DER @558610 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:a73ba1c8f3037312`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @603220; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @757344; lib/x86/libjingle_peerconnection_so.so DER @572652 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:bcf755822efee6a5`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @586726; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @740850; lib/x86/libjingle_peerconnection_so.so DER @556158 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:d0de98278671bc5c`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @593552; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @747676; lib/x86/libjingle_peerconnection_so.so DER @562984 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:4d173440c3a7e321`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @595513; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @749637; lib/x86/libjingle_peerconnection_so.so DER @564945 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:72b174268ea190ff`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @588256; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @742380; lib/x86/libjingle_peerconnection_so.so DER @557688 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:75ed4f5618e69d3f`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @592685; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @746809; lib/x86/libjingle_peerconnection_so.so DER @562117 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:7af4ff619b14f911`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @589764; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @743888; lib/x86/libjingle_peerconnection_so.so DER @559196 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:8e4a527d7448a16e`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `FluffyChat` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `APK Signing Block v2 signer 1 @198389780; APK Signing Block v3 signer 1 API 24-2147483647 @198391322; META-INF/815B2BF7.RSA v1 signer` |
| Source | observed |

- No rule hits.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:aed6f55d6731d42d`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @596482; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @750606; lib/x86/libjingle_peerconnection_so.so DER @565914 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-4096-public-key` (`key:rsa-4096-public-key:32a0b1cf255605f0`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @601793; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @755917; lib/x86/libjingle_peerconnection_so.so DER @571225 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-4096-public-key` (`key:rsa-4096-public-key:72ca85b1ae6417e8`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `Flutter (libapp.so)` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/armeabi-v7a/libapp.so PEM CERTIFICATE #2 @0; lib/x86_64/libapp.so PEM CERTIFICATE #2 @0` |
| Source | observed |

- No rule hits.

### Keys: `RSA-4096-public-key` (`key:rsa-4096-public-key:abf6ae20f777b76f`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @739479; lib/x86/libjingle_peerconnection_so.so DER @554787 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-4096-public-key` (`key:rsa-4096-public-key:ad268d794841469a`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @594098; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @748222; lib/x86/libjingle_peerconnection_so.so DER @563530 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-4096-public-key` (`key:rsa-4096-public-key:b93ed3fb609720e2`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @738108; lib/x86/libjingle_peerconnection_so.so DER @553416 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-4096-public-key` (`key:rsa-4096-public-key:d4b1fb5ed93ac965`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @591257; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @745381; lib/x86/libjingle_peerconnection_so.so DER @560689 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-4096-public-key` (`key:rsa-4096-public-key:d63dd581292db7ab`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @600287; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @754411; lib/x86/libjingle_peerconnection_so.so DER @569719 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-4096-public-key` (`key:rsa-4096-public-key:f6cd75f3c8b8155e`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @598128; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @752252; lib/x86/libjingle_peerconnection_so.so DER @567560 (+1 more)` |
| Source | observed |

- No rule hits.

### Keys: `UnifiedPush` (`keydef:unifiedpush:f47880e139604398`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Status inherited from | `alg:aes-128:b5aa34ec0f637998` |
| Highest severity | none |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.dex Ljt1;->k()Ljavax/crypto/SecretKey; @44` |
| Source | observed |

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
| Evidence | `classes.dex Lwu;->a(Ljavax/net/ssl/SSLSocket;)Lvu; @184` |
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
| Evidence | `classes.dex Lwu;->a(Ljavax/net/ssl/SSLSocket;)Lvu; @191` |
| Source | observed |

- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Protocols: `TLS` (`proto:tls-platform:58233fadcd79dedf`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `FluffyChat`, `unattributed` |
| Usage | CALLED, CONFIG |
| Confidence | HIGH |
| Evidence | `AndroidManifest.xml application; classes.dex Lav;->h()Ljavax/net/ssl/SSLContext; @6; classes.dex Lav;->h()Ljavax/net/ssl/SSLContext; @18 (+3 more)` |
| Source | observed |

- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Certificates: `apk-signer:057ac45164a2e6e3` (`cert:fdroid:f47be4019a378431`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `FluffyChat` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `APK Signing Block v2 signer 1 @198389780; APK Signing Block v3 signer 1 API 24-2147483647 @198391322; META-INF/815B2BF7.RSA v1 signer` |
| Source | observed |

- No rule hits.

### Certificates: `COMODO ECC Certification Authority` (`cert:comodo-ecc-certification-authority:ca2ba2c49a6702e2`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @597475; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @751599; lib/x86/libjingle_peerconnection_so.so DER @566907 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `COMODO RSA Certification Authority` (`cert:comodo-rsa-certification-authority:402aed8d1dfb6fbe`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @598128; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @752252; lib/x86/libjingle_peerconnection_so.so DER @567560 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `DigiCert Assured ID Root G2` (`cert:digicert-assured-id-root-g2:a8839ed64f86a630`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @588256; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @742380; lib/x86/libjingle_peerconnection_so.so DER @557688 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `DigiCert Assured ID Root G3` (`cert:digicert-assured-id-root-g3:3802750dc0dd30df`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @589178; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @743302; lib/x86/libjingle_peerconnection_so.so DER @558610 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `DigiCert Global Root G2` (`cert:digicert-global-root-g2:e4f13a846e30e996`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @589764; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @743888; lib/x86/libjingle_peerconnection_so.so DER @559196 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `DigiCert Global Root G3` (`cert:digicert-global-root-g3:24c8d7a83d7e5c03`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @590678; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @744802; lib/x86/libjingle_peerconnection_so.so DER @560110 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `DigiCert Trusted Root G4` (`cert:digicert-trusted-root-g4:2b244b6c0d981b85`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @591257; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @745381; lib/x86/libjingle_peerconnection_so.so DER @560689 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `GlobalSign` (`cert:globalsign:092ae0797ecb592f`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @594098; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @748222; lib/x86/libjingle_peerconnection_so.so DER @563530 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `GlobalSign` (`cert:globalsign:141503c0f5311783`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-256:6fedd82cc8976d69` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @587776; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @741900; lib/x86/libjingle_peerconnection_so.so DER @557208 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `GlobalSign` (`cert:globalsign:19b801311b28ea87`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @592685; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @746809; lib/x86/libjingle_peerconnection_so.so DER @562117 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `GlobalSign` (`cert:globalsign:d48c2a899f5737f0`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @593552; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @747676; lib/x86/libjingle_peerconnection_so.so DER @562984 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `Go Daddy Root Certificate Authority - G2` (`cert:go-daddy-root-certificate-authority-g2:767016819423b45a`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @595513; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @749637; lib/x86/libjingle_peerconnection_so.so DER @564945 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `GTS Root R1` (`cert:gts-root-r1:c7c3f8fd4ac90728`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @583984; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @738108; lib/x86/libjingle_peerconnection_so.so DER @553416 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `GTS Root R2` (`cert:gts-root-r2:0c92b245c3b80e4c`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @585355; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @739479; lib/x86/libjingle_peerconnection_so.so DER @554787 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `GTS Root R3` (`cert:gts-root-r3:fc80c03fe9a27c55`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @586726; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @740850; lib/x86/libjingle_peerconnection_so.so DER @556158 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `GTS Root R4` (`cert:gts-root-r4:2323688a8f78e363`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @587251; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @741375; lib/x86/libjingle_peerconnection_so.so DER @556683 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `ISRG Root X1` (`cert:isrg-root-x1:8f0cf1dbbf734046`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `Flutter (libapp.so)` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libapp.so PEM CERTIFICATE #2 @0; lib/armeabi-v7a/libapp.so PEM CERTIFICATE #2 @0; lib/x86_64/libapp.so PEM CERTIFICATE #2 @0` |
| Source | observed |

- No rule hits.

### Certificates: `ISRG Root X2` (`cert:isrg-root-x2:4e95c6be62117a5d`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `Flutter (libapp.so)` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libapp.so PEM CERTIFICATE #1 @0; lib/armeabi-v7a/libapp.so PEM CERTIFICATE #1 @0; lib/x86_64/libapp.so PEM CERTIFICATE #1 @0` |
| Source | observed |

- No rule hits.

### Certificates: `SSL.com Client ECC Root CA 2022` (`cert:ssl-com-client-ecc-root-ca-2022:970e2052c403cf89`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @603220; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @757344; lib/x86/libjingle_peerconnection_so.so DER @572652 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `SSL.com Client RSA Root CA 2022` (`cert:ssl-com-client-rsa-root-ca-2022:6223a37b53967f77`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @601793; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @755917; lib/x86/libjingle_peerconnection_so.so DER @571225 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `Starfield Root Certificate Authority - G2` (`cert:starfield-root-certificate-authority-g2:8f1434e219a0b7d8`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @596482; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @750606; lib/x86/libjingle_peerconnection_so.so DER @565914 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `USERTrust ECC Certification Authority` (`cert:usertrust-ecc-certification-authority:70b62aa2dbc34e18`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @599628; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @753752; lib/x86/libjingle_peerconnection_so.so DER @569060 (+1 more)` |
| Source | observed |

- No rule hits.

### Certificates: `USERTrust RSA Certification Authority` (`cert:usertrust-rsa-certification-authority:822565ba22d02fe6`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `libjingle_peerconnection_so.so` |
| Usage | CONTAINED |
| Confidence | MEDIUM |
| Evidence | `lib/arm64-v8a/libjingle_peerconnection_so.so DER @600287; lib/armeabi-v7a/libjingle_peerconnection_so.so DER @754411; lib/x86/libjingle_peerconnection_so.so DER @569719 (+1 more)` |
| Source | observed |

- No rule hits.

## Library capabilities (not evidence of use)

- `Flutter (libflutter.so)` contains `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ML-KEM-768`, `TLS (dart)`, `X25519MLKEM768`
- `SQLCipher (libsqlcipher.so)` contains `2.16.840.1.101.3.4.3.13`, `2.16.840.1.101.3.4.3.14`, `2.16.840.1.101.3.4.3.15`, `2.16.840.1.101.3.4.3.16`, `2.16.840.1.101.3.4.3.17`, `2.16.840.1.101.3.4.3.18`, `2.16.840.1.101.3.4.3.19`, `2.16.840.1.101.3.4.4.1`, `2.16.840.1.101.3.4.4.2`, `2.16.840.1.101.3.4.4.3`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ML-KEM-768`, `TLS (bundled:openssl@3.6.2)`
- `libjingle_peerconnection_so.so` contains `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ML-KEM-768`, `TLS (bundled:boringssl@unknown)`, `X25519MLKEM768`
- `libwebcrypto.so` contains `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ML-KEM-768`, `TLS (bundled:boringssl@unknown)`, `X25519MLKEM768`

## Protector findings

No protector findings. These are kept out of the app's counts.

## Coverage

Coverage: MINIMAL (16.57% of code bytes analysed: 5981448 of 36095824 bytes). Scan complete: yes.

This inventory is a lower bound.

| Signal | Affects | Detail |
|---|---|---|
| `CODE-SHARE` | MINIMAL | `16.57% of code bytes analysed (5981448 of 36095824)` |
| `FRAMEWORK-FLUTTER` | MINIMAL | `Flutter: Dart code is not analysed (30114376 code bytes, DEX 5981448); Flutter plugin DEX is analysed.` |
| `JS-OTHER-FOLDER` | note | `3 JavaScript file(s) outside the usual folders were searched for libraries, keys and pins. File(s): …ets/packages/flutter_local_notifications_web/web/notifications_service_worker.js, assets/flutter_assets/packages/media_kit/assets/web/hls1.4.10.js, assets/flutter_assets/packages/wakelock_plus/assets/no_sleep.js` |
| `MANIFEST-CLASSES-MISSING` | note | `1 of 27 manifest class(es) not defined in any loaded DEX, not an entry point and no other protector signal (note only): chat.fluffy.fluffychat.FcmPushService` |
| `NSC-STACK-SCOPE` | note | ``NSC pins apply only to platform HTTP stacks (OkHttp, HttpsURLConnection, cronet_http). Dart `dart:io` traffic ignores the NSC; its pinning and trust settings are not analysed.`` |

Not analysed:

- `Algorithm names, key sizes and other arguments are resolved from constants in the same method and from static fields. Wrapper methods that take the algorithm as a parameter, getters, enums and R8-outlined code may leave values runtime-determined.`
- `Dart code (Flutter) is not analysed; only its strings are scanned.`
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

Generated by CBOMatic `0.2.0` with rule pack `2027.01.0` on reproducible build, evaluated as of 2027-01-01, from static analysis of `chat.fluffy.fluffychat_3580.apk` (SHA-256 `d784396550127c1acaf7813aacc2b96f15cd7af5fbb4d7edc2f709da5e669b3d`). Coverage: MINIMAL (16.57% of code bytes analysed). Artefact role: `unknown`. Non-default options: none. This is an inventory aid, not an audit opinion or a certification. Field layout follows CERT-In Technical Guidelines on SBOM/QBOM/CBOM/AIBOM/HBOM v2.0, Table 9; CBOMatic is not affiliated with or endorsed by CERT-In, SBI or any bank. Fields marked 'declared' are the vendor's statements.

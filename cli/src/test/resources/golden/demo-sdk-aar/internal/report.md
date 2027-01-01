> Coverage: FULL (100.00% of code bytes) · Confidential: contains security-sensitive information

# CBOMatic report: `demo-sdk` `2.4.0`
RSA in this file: 0 weak today, 0 weak but only stored in bundled code, 0 to check, 1 not determined, 2 fine today. 'Fine today' means RSA of 2048 bits or more where no rule found a weak padding or hash in use. A key size alone does not show the padding. A certificate's own SHA-1 or MD5 self-signature does not count: nothing relies on it. Such RSA needs a migration plan, not an urgent fix.


## Header

| Field | Value |
|---|---|
| Artefact | `demo-sdk.aar` |
| SHA-256 | `65c9be4e0800681468a3080e6662f13821774af6874ed464387f47baf7dd5880` |
| Input kind | AAR |
| Library | `demo-sdk` (from pom.properties) |
| Version | `2.4.0` (from pom.properties) |
| Evaluation date | 2027-04-16 |
| Generated on | reproducible build |
| Artefact role | `unknown` |
| Tool | CBOMatic `0.1.0-dev` |
| Rule pack | `default 2027.01.0` (2027-01-01) |
| Pin-db date | 2026-12-19 |
| Scan complete | yes |
| Exit | 0 - OK: the scan finished and no check failed. |

- Signature, permissions and network settings belong to the app that uses this library and were not checked. Libraries it needs but does not contain were not checked.

## Summary


### Counts by status, quantum status and severity

Assets counted: 14 (CALLED/CONFIG only; protector findings are listed separately).

| Status | Assets |
|---|---|
| WEAK_NOW | 3 |
| ACTION_REQUIRED | 0 |
| QUANTUM_VULNERABLE | 5 |
| LEGACY | 2 |
| UNKNOWN | 0 |
| HYBRID | 0 |
| PQC | 0 |
| QUANTUM_RESISTANT | 4 |

| Quantum status | Assets |
|---|---|
| QUANTUM_VULNERABLE | 7 |
| QUANTUM_RESISTANT | 5 |
| PQC | 0 |
| HYBRID | 0 |
| UNKNOWN | 2 |

| Severity | Rule hits |
|---|---|
| CRITICAL | 1 |
| HIGH | 1 |
| MEDIUM | 1 |
| LOW | 7 |
| INFO | 6 |

### Fix before release

- CRITICAL `FIND-TRUST-ALL` on asset `TLS` (`proto:tls-platform:58233fadcd79dedf`): A TrustManager accepts every certificate, so anyone on the network can read and change the traffic.
- HIGH `WEAK-TLS-LT12` on asset `TLS` (`proto:tls-platform:4c7d35e1d0bb55ac`): This library explicitly asks for a TLS/SSL version below TLS 1.2.

### Plan (dated)

- MEDIUM `WEAK-AES-ECB` on asset `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`): AES in ECB mode leaks patterns of the plaintext.
- LOW `QV-RSA` on asset `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `assets/demo-ca.pem PEM CERTIFICATE #1; classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->sign([B)[B`.
- LOW `QV-RSA` on asset `RSA-PKCS1-1.5-SHA-256` (`alg:rsa-pkcs1-1-5-sha-256:c5f8209f34f5a99e`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->sign([B)[B`.
- LOW `QV-RSA` on asset `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `assets/demo-ca.pem PEM CERTIFICATE #1`.
- LOW `LEGACY-SHA1-OTHER` on asset `SHA-1` (`alg:sha-1:5af4f07de95bf363`): SHA-1 outside signatures and key derivation. Where it protects data, NIST calls it deprecated now and disallows it after 2030 (US federal reference).

### Depends on Android/Play or a library owner

- LOW `LEGACY-MD5-OTHER` (Depends on a library owner) on asset `MD5` (`alg:md5:1282fea507fd8281`): MD5 outside signatures and key derivation; acceptable only where collision resistance is not needed.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:4c7d35e1d0bb55ac`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:58233fadcd79dedf`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.

### Information

- INFO `SYM-OK` on asset `AES` (`alg:aes:0c70a96da5607a80`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-256` (`alg:aes-256:3079453204441955`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-256-GCM` (`alg:aes-256-gcm:b1f33ad78f553788`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `MAC-OK` on asset `HMAC-SHA-256` (`alg:hmac-sha-256:a26bc9d21ab4bf12`): HMAC with SHA-2 or SHA-3; no quantum action needed.
- INFO `SELF-SIG-INFO` on asset `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`): Self-signature of a self-signed trust anchor; nothing relies on it. Found at: `assets/demo-ca.pem PEM CERTIFICATE #1`.

### Top 5 actions

1. CRITICAL `FIND-TRUST-ALL` on `TLS` (`proto:tls-platform:58233fadcd79dedf`): Remove the trust-all TrustManager and use the platform default. Pins in a Network Security Config are set by the app that uses this library.
2. HIGH `WEAK-TLS-LT12` on `TLS` (`proto:tls-platform:4c7d35e1d0bb55ac`): Enable only TLS 1.2 and TLS 1.3 on the socket or HTTP client (setEnabledProtocols or OkHttp ConnectionSpec), and remove older versions.
3. MEDIUM `WEAK-AES-ECB` on `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`): Use AES-GCM with a fresh random IV for every encryption.
4. LOW `QV-TLS-KEX` on `TLS` (`proto:tls-platform:4c7d35e1d0bb55ac`): Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date.
5. LOW `QV-TLS-KEX` on `TLS` (`proto:tls-platform:58233fadcd79dedf`): Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date.

### Dated deadlines

| Rule | Applies to | Deprecated | Disallowed | Jurisdiction |
|---|---|---|---|---|
| `LEGACY-SHA1-OTHER` | SHA-1 where it protects data, outside signatures | now | after 2030 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA of 2048 bits or more, for signatures or OAEP | after 2028 | after 2032 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA, key size not known | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-TLS-KEX` | TLS key exchange, depends on the group agreed with the server | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |

These NIST dates bind US federal systems; for others they are a reference. They are for new signatures, new keys and newly protected data. Deprecated means still allowed, with some risk. NIST still allows checking old signatures, recovering old keys and reading old data (legacy use).

## Assets


### Algorithms: `AES` (`alg:aes:0c70a96da5607a80`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `demo-sdk` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->legacy([B[B)[B` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-256` (`alg:aes-256:3079453204441955`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `demo-sdk` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->seal([B)[B` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-256-GCM` (`alg:aes-256-gcm:b1f33ad78f553788`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `demo-sdk` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->seal([B)[B` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | MEDIUM |
| Owner | `demo-sdk` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->legacy([B[B)[B` |
| Source | observed |

- MEDIUM `WEAK-AES-ECB` (Plan (dated)): AES in ECB mode leaks patterns of the plaintext. What to do: Use AES-GCM with a fresh random IV for every encryption. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 3 initial public draft (Oct 2024) §2.2 Table 2: ECB disallowed for data encryption; NIST SP 800-38A; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `HMAC-SHA-256` (`alg:hmac-sha-256:a26bc9d21ab4bf12`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `demo-sdk` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->tag([B[B)[B; classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->tag([B[B)[B` |
| Source | observed |

- INFO `MAC-OK` (Information): HMAC with SHA-2 or SHA-3; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `MD5` (`alg:md5:1282fea507fd8281`)

| Field | Value |
|---|---|
| Status | LEGACY |
| Quantum status | UNKNOWN |
| Highest severity | LOW |
| Owner | `demo-util.jar` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `libs/demo-util.jar!/com/example/util/Checksums.class Lcom/example/util/Checksums;->md5([B)[B` |
| Source | observed |

- LOW `LEGACY-MD5-OTHER` (Depends on a library owner): MD5 outside signatures and key derivation; acceptable only where collision resistance is not needed. What to do: Check that this use does not need collision resistance, and plan a move to SHA-256. CWE: `CWE-328`. Sources: NIST IR 8547 (final, Oct 2026).

### Algorithms: `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `demo-sdk` |
| Usage | CALLED, CONFIG |
| Confidence | HIGH |
| Evidence | `assets/demo-ca.pem PEM CERTIFICATE #1; classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->sign([B)[B` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `assets/demo-ca.pem PEM CERTIFICATE #1; classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->sign([B)[B`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-PKCS1-1.5-SHA-256` (`alg:rsa-pkcs1-1-5-sha-256:c5f8209f34f5a99e`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | NOT DETERMINED: key size |
| Highest severity | LOW |
| Owner | `demo-sdk` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->sign([B)[B` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->sign([B)[B`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-PKCS1-1.5-SHA-256-2048` (`alg:rsa-pkcs1-1-5-sha-256-2048:b9973a13d0b34a56`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `demo-sdk` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `assets/demo-ca.pem PEM CERTIFICATE #1` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `assets/demo-ca.pem PEM CERTIFICATE #1`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- INFO `SELF-SIG-INFO` (Information): Self-signature of a self-signed trust anchor; nothing relies on it. Found at: `assets/demo-ca.pem PEM CERTIFICATE #1`. What to do: No action needed.

### Algorithms: `SHA-1` (`alg:sha-1:5af4f07de95bf363`)

| Field | Value |
|---|---|
| Status | LEGACY |
| Quantum status | UNKNOWN |
| Highest severity | LOW |
| Owner | `demo-sdk` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.jar!/com/example/paysdk/PayCrypto.class Lcom/example/paysdk/PayCrypto;->fingerprint([B)[B` |
| Source | observed |

- LOW `LEGACY-SHA1-OTHER` (Plan (dated)): SHA-1 outside signatures and key derivation. Where it protects data, NIST calls it deprecated now and disallows it after 2030 (US federal reference). What to do: Check that this use does not need collision resistance, and plan a move to SHA-256, before the end of 2030 where it protects data (US federal reference). CWE: `CWE-328`. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; NIST IR 8547 (final, Oct 2026); NIST SP 800-131A Rev. 2 §9.

### Keys: `RSA-2048-public-key` (`key:rsa-2048-public-key:04c8ac02458136d8`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `demo-sdk` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `assets/demo-ca.pem PEM CERTIFICATE #1` |
| Source | observed |

- No rule hits.

### Protocols: `TLS` (`proto:tls-platform:4c7d35e1d0bb55ac`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | HIGH |
| Owner | `demo-sdk` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.jar!/com/example/paysdk/PayTls.class Lcom/example/paysdk/PayTls;->context()Ljavax/net/ssl/SSLContext;` |
| Source | observed |

- HIGH `WEAK-TLS-LT12` (Fix before release): This library explicitly asks for a TLS/SSL version below TLS 1.2. What to do: Enable only TLS 1.2 and TLS 1.3 on the socket or HTTP client (setEnabledProtocols or OkHttp ConnectionSpec), and remove older versions. CWE: `CWE-327`. Sources: RFC 8996; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Protocols: `TLS` (`proto:tls-platform:58233fadcd79dedf`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | CRITICAL |
| Owner | `demo-sdk` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `classes.jar!/com/example/paysdk/PayTls$AcceptAll.class Lcom/example/paysdk/PayTls$AcceptAll;->checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V` |
| Source | observed |

- CRITICAL `FIND-TRUST-ALL` (Fix before release): A TrustManager accepts every certificate, so anyone on the network can read and change the traffic. What to do: Remove the trust-all TrustManager and use the platform default. Pins in a Network Security Config are set by the app that uses this library. CWE: `CWE-295`. Sources: OWASP MASVS-NETWORK; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Certificates: `Demo SDK CA` (`cert:demo-sdk-ca:f5770eee6c68e9e1`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `demo-sdk` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `assets/demo-ca.pem PEM CERTIFICATE #1` |
| Source | observed |

- No rule hits.

## Library capabilities (not evidence of use)

None found.

## Protector findings

No protector findings. These are kept out of the library's counts.

## Coverage

Coverage: FULL (100.00% of code bytes analysed: 3846 of 3846 bytes). Scan complete: yes.

| Signal | Affects | Detail |
|---|---|---|
| `CODE-SHARE` | note | `100.00% of code bytes analysed (3846 of 3846)` |
| `LIB-BUILD-FILES` | note | `consumer rules, R.txt, lint.jar and api.jar are build files and were not checked as code (2 file(s), for example R.txt)` |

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

- CBOMatic performs static analysis of the library file (AAR or JAR); its class files are converted to DEX in memory. It does not run the library, does not decompile it to source and does not observe network traffic.
- Usage kinds: CALLED means the library's code calls a crypto API with this algorithm; CONFIG means a configuration file (for example the network security config) selects it; CAPABILITY: The code is in this library. The scan found no call that uses it. Counts and tables cover CALLED and CONFIG only.
- Coverage states how much of the code was analysed (share of code bytes, with signals such as protectors, frameworks and code loaded at runtime). When coverage is not FULL, the inventory is a lower bound.
- Values that cannot be seen in the library file are marked with footnotes [F1] to [F7] in the CSV files; vendor statements from the supplement file are marked as declared.
- Quantum-vulnerability findings are not CVEs. Status and quantum status follow the rule pack named in the disclaimer and the evaluation date.
- This report is an inventory aid, not an audit opinion or a certification.

## Disclaimer

Generated by CBOMatic `0.1.0-dev` with rule pack `2027.01.0` on reproducible build, evaluated as of 2027-04-16, from static analysis of `demo-sdk.aar` (SHA-256 `65c9be4e0800681468a3080e6662f13821774af6874ed464387f47baf7dd5880`). Coverage: FULL (100.00% of code bytes analysed). Artefact role: `unknown`. Non-default options: none. This is an inventory aid, not an audit opinion or a certification. Field layout follows CERT-In Technical Guidelines on SBOM/QBOM/CBOM/AIBOM/HBOM v2.0, Table 9; CBOMatic is not affiliated with or endorsed by CERT-In, SBI or any bank. Fields marked 'declared' are the vendor's statements.

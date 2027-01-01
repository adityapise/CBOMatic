> Coverage: REDUCED (100.00% of code bytes) · Confidential: contains security-sensitive information

# CBOMatic report: `dev.droidcbom.zoo.kotlin` `0.1-zoo` (1)
RSA in this file: 3 weak today, 0 weak but only stored in bundled code, 1 to check, 4 not determined, 4 fine today. 'Fine today' means RSA of 2048 bits or more where no rule found a weak padding or hash in use. A key size alone does not show the padding. A certificate's own SHA-1 or MD5 self-signature does not count: nothing relies on it. Such RSA needs a migration plan, not an urgent fix.


## Header

| Field | Value |
|---|---|
| Artefact | `zoo-kotlin-r8.aab` |
| SHA-256 | `f92be923afef30ce49613428c864ff41bcfe431b2c63f04b53f0f0e6a14b410d` |
| Input kind | AAB |
| Package | `dev.droidcbom.zoo.kotlin` |
| Version | `0.1-zoo` (1) |
| Evaluation date | 2027-04-16 |
| Generated on | reproducible build |
| Artefact role | `unknown` |
| Tool | CBOMatic `0.1.0-dev` |
| Rule pack | `default 2027.01.0` (2027-01-01) |
| Pin-db date | 2026-12-19 |
| Scan complete | yes |
| Exit | 0 - OK: the scan finished and no check failed. |
| App-signing certificate | not in the bundle; declare it with --app-signing-cert-sha256 or in the supplement file. PQ signing is a Play App Signing setting, not visible in the bundle. |

Warnings:

- `CBM-W003 - not all of the app's code could be read, so this list is a lower bound: coverage REDUCED, 100.00% of code bytes analysed. See the Coverage section.`

## Summary


### Counts by status, quantum status and severity

Assets counted: 66 (CALLED/CONFIG only; protector findings are listed separately).

| Status | Assets |
|---|---|
| WEAK_NOW | 23 |
| ACTION_REQUIRED | 3 |
| QUANTUM_VULNERABLE | 19 |
| LEGACY | 2 |
| UNKNOWN | 5 |
| HYBRID | 0 |
| PQC | 0 |
| QUANTUM_RESISTANT | 14 |

| Quantum status | Assets |
|---|---|
| QUANTUM_VULNERABLE | 28 |
| QUANTUM_RESISTANT | 19 |
| PQC | 0 |
| HYBRID | 0 |
| UNKNOWN | 19 |

| Severity | Rule hits |
|---|---|
| CRITICAL | 0 |
| HIGH | 10 |
| MEDIUM | 22 |
| LOW | 23 |
| INFO | 25 |

### Fix before release

- HIGH `FIND-HARDCODED-KEY` on asset `AES-128-bit-hardcoded-key` (`secret:aes-128-bit-hardcoded-key:c6e0e4b33f03a318`): Hard-coded symmetric key: anyone with the APK can extract it. The key is low-entropy (guessable).
- HIGH `FIND-HARDCODED-KEY` on asset `AES-256-bit-hardcoded-key` (`secret:aes-256-bit-hardcoded-key:b50750c441e56df7`): Hard-coded symmetric key: anyone with the APK can extract it.
- HIGH `WEAK-STATIC-IV` on asset `AES-GCM` (`alg:aes-gcm:908f024c75c58b64`): Constant IV/nonce.
- HIGH `FIND-HARDCODED-KEY` on asset `HmacSHA256-128-bit-hardcoded-key` (`secret:hmacsha256-128-bit-hardcoded-key:1f6fec6f92ae611a`): Hard-coded symmetric key: anyone with the APK can extract it. The key is low-entropy (guessable).
- HIGH `WEAK-RSA-LT2048` on asset `RSA-1024` (`alg:rsa-1024:b292c97846d0f39b`): RSA key shorter than 2048 bits: weak today. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @735`.
- HIGH `WEAK-DIGEST-AS-KDF` on asset `SHA-256` (`alg:sha-256:93cc15dd4bec740c`): A plain hash is used to derive a key; this is fast to brute-force.
- HIGH `WEAK-DIGEST-AS-KDF` on asset `SHA-384` (`alg:sha-384:fbfd7588e29bee53`): A plain hash is used to derive a key; this is fast to brute-force.
- HIGH `WEAK-TLS-LT12` on asset `TLS` (`proto:tls-platform:4c7d35e1d0bb55ac`): The app explicitly asks for a TLS/SSL version below TLS 1.2.
- HIGH `WEAK-TLS-LT12` on asset `TLS` (`proto:tls-platform:d1daca1ec5dc60bf`): The app explicitly asks for a TLS/SSL version below TLS 1.2.
- HIGH `WEAK-TLS-LT12` on asset `TLS` (`proto:tls-platform:ea7118c48d566069`): The app explicitly asks for a TLS/SSL version below TLS 1.2.

### Plan (dated)

- MEDIUM `WEAK-3DES-ENC` on asset `3DES` (`alg:3des:d78e295ca26a3657`): Triple DES encryption (or 2-key Triple DES in any use) is disallowed by NIST.
- MEDIUM `WEAK-3DES-ENC` on asset `3DES-CBC` (`alg:3des-cbc:8bf0f77d1eb87258`): Triple DES encryption (or 2-key Triple DES in any use) is disallowed by NIST.
- MEDIUM `WEAK-3DES-ENC` on asset `3DES-ECB` (`alg:3des-ecb:cb97504096ea622d`): Triple DES encryption (or 2-key Triple DES in any use) is disallowed by NIST.
- MEDIUM `WEAK-STATIC-IV` on asset `AES-CBC` (`alg:aes-cbc:baab5e2222e9ce4e`): Constant IV/nonce.
- MEDIUM `WEAK-AES-ECB` on asset `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`): AES in ECB mode leaks patterns of the plaintext. (Android default for bare "AES")
- MEDIUM `WEAK-GCM-TAG` on asset `AES-GCM` (`alg:aes-gcm:908f024c75c58b64`): GCM tag shorter than 96 bits (SP 800-38D allows 32/64 only under Appendix C limits).
- MEDIUM `WEAK-BLOWFISH` on asset `Blowfish` (`alg:blowfish:efad8ff15b6736f7`): Blowfish has a 64-bit block, so long messages under one key become unsafe; it is not a NIST block cipher.
- MEDIUM `WEAK-BLOWFISH` on asset `Blowfish-CBC` (`alg:blowfish-cbc:7da77f6fe815fed2`): Blowfish has a 64-bit block, so long messages under one key become unsafe; it is not a NIST block cipher.
- MEDIUM `CERT-EXPIRED` on asset `droidcbom zoo expired test CA` (`cert:droidcbom-zoo-expired-test-ca:f1ba4e2570d81fb9`): An embedded, trusted or pinned certificate has expired.
- MEDIUM `QV-ECDH` on asset `ECDH` (`alg:ecdh:40acea44c4088c37`): Elliptic-curve key agreement (ECDH, X25519, X448 or classical HPKE/DHKEM) can be broken by a large quantum computer (Shor's algorithm).
- MEDIUM `WEAK-DES` on asset `PBEWithMD5AndDES` (`alg:pbewithmd5anddes:4baf469a7c037c21`): DES has a 56-bit key and can be broken today.
- MEDIUM `WEAK-PBKDF-ITER` on asset `PBKDF2-SHA-1` (`alg:pbkdf2-sha-1:ff0cb7cd431512cd`): PBKDF2 iteration count below the OWASP minimum for its hash (SHA-256 600 000, SHA-512 220 000, SHA-1 1 400 000).
- MEDIUM `PIN-SHA1` on asset `pinned key sha1/Kw7VzxkK…` (`pin:sha1-pin:8b2db3399ca19614`): OkHttp pin uses a SHA-1 hash of the key.
- MEDIUM `PIN-EXPIRY` on asset `pinned key sha256/u7n6fnBR…` (`pin:sha256-pin:d2e30d6abde3b383`): The pin-set expiration date is past or near. Pinning is disabled after 2027-05-01 (Android fails open).
- MEDIUM `PIN-NO-BACKUP` on asset `pinned key sha256/u7n6fnBR…` (`pin:sha256-pin:d2e30d6abde3b383`): The pin set has only one pin, so a key change on the server breaks the app.
- MEDIUM `CHECK-RSA-RAW` on asset `RSA` (`alg:rsa:1f79fa0c1cd15cda`): This RSA call adds no padding itself. That is safe only if the code pads the data first, as some signature libraries do. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @380`.
- MEDIUM `QV-RSA` on asset `RSA-PKCS1-1.5` (`alg:rsa-pkcs1-1-5:12cb5ee87d18637b`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @437`.
- MEDIUM `WEAK-RSA-PKCS1V15-ENC` on asset `RSA-PKCS1-1.5` (`alg:rsa-pkcs1-1-5:12cb5ee87d18637b`): RSA encryption with PKCS\#1 v1.5 padding is open to padding-oracle attacks; NIST disallowed it after 2023. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @437`.
- MEDIUM `WEAK-SHA1-SIG` on asset `RSA-PKCS1-1.5-SHA-1` (`alg:rsa-pkcs1-1-5-sha-1:ac4d3cb49e18e52e`): SHA-1 in a signature that is relied on; SHA-1 collisions are practical. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @597`.
- MEDIUM `NSC-CLEARTEXT` on asset `TLS` (`proto:tls-platform:58233fadcd79dedf`): Cleartext (unencrypted) HTTP traffic is permitted, explicitly or by default.
- MEDIUM `NSC-OVERRIDE-PINS` on asset `TLS` (`proto:tls-platform:58233fadcd79dedf`): The Network Security Config lets user-installed CAs bypass the pins (overridePins="true").
- MEDIUM `FIND-KEYSTORE-CONST-PW` on component `unattributed` (`comp:unattributed:unattributed:bdae060d6c4006db`): A key store is opened with a constant password written in the code.
- LOW `QV-EC` on asset `EC-P-256` (`alg:ec-p-256:6fedd82cc8976d69`): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm).
- LOW `QV-EC` on asset `EC-P-384` (`alg:ec-p-384:e0af885185ef65d9`): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm).
- LOW `QV-ECDSA` on asset `ECDSA-P-384-SHA-384` (`alg:ecdsa-p-384-sha-384:5e1a216375769e4b`): ECDSA can be broken by a large quantum computer (Shor's algorithm).
- LOW `QV-ECDSA` on asset `ECDSA-SHA-256` (`alg:ecdsa-sha-256:3ec1db58c66ff6eb`): ECDSA can be broken by a large quantum computer (Shor's algorithm).
- LOW `QV-ECDSA` on asset `ECDSA-SHA-512` (`alg:ecdsa-sha-512:beef2b2896b7e591`): ECDSA can be broken by a large quantum computer (Shor's algorithm).
- LOW `LEGACY-MD5-OTHER` on asset `MD5` (`alg:md5:1282fea507fd8281`): MD5 outside signatures and key derivation; acceptable only where collision resistance is not needed.
- LOW `LEGACY-SHA1-KDF` on asset `PBKDF2-SHA-1` (`alg:pbkdf2-sha-1:ff0cb7cd431512cd`): SHA-1 in HMAC or key derivation. NIST's dates for HMAC and PBKDF2 with SHA-1: deprecated now, disallowed after 2030 (US federal reference).
- LOW `QV-RSA` on asset `RSA` (`alg:rsa:04041aa7bd43230c`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @249`.
- LOW `QV-RSA` on asset `RSA` (`alg:rsa:1f79fa0c1cd15cda`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @380`.
- LOW `QV-RSA` on asset `RSA-1024` (`alg:rsa-1024:b292c97846d0f39b`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @735`.
- LOW `QV-RSA` on asset `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @710; base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @738`.
- LOW `QV-RSA` on asset `RSA-3072` (`alg:rsa-3072:3e464a8fd7553d14`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `META-INF/ZOO-RELE.RSA JAR signature (upload key); base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @422`.
- LOW `QV-RSA` on asset `RSA-4096` (`alg:rsa-4096:74ef03ebd349319c`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `base/res/raw/pub.der DER object #1 @0`.
- LOW `QV-RSA` on asset `RSA-OAEP-SHA-1-MGF1-SHA-1` (`alg:rsa-oaep-sha-1-mgf1-sha-1:e7df7d0de0c045eb`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @471`.
- LOW `QV-RSA` on asset `RSA-OAEP-SHA-256-MGF1-SHA-256` (`alg:rsa-oaep-sha-256-mgf1-sha-256:4f12f8a7c8a498c5`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @513`.
- LOW `QV-RSA` on asset `RSA-PKCS1-1.5-SHA-1` (`alg:rsa-pkcs1-1-5-sha-1:ac4d3cb49e18e52e`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @597`.
- LOW `QV-RSA` on asset `RSA-PSS-SHA-384-MGF1-SHA-384` (`alg:rsa-pss-sha-384-mgf1-sha-384:bb5508ff48e545aa`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @555`.
- LOW `LEGACY-SHA1-OTHER` on asset `SHA-1` (`alg:sha-1:5af4f07de95bf363`): SHA-1 outside signatures and key derivation. Where it protects data, NIST calls it deprecated now and disallows it after 2030 (US federal reference).
- INFO `RNG-SEED-SUPPLEMENTAL` on asset `platform-default` (`alg:platform-default:c511c3e030b773cd`): Android's default SecureRandom (Conscrypt OpenSSLRandom; also SHA1PRNG without a provider on Android 7+) ignores setSeed: the constant seed has no effect. Remove it.
- INFO `RNG-SEED-SUPPLEMENTAL` on asset `SHA1PRNG` (`alg:sha1prng:c73e2728c3f2ea1f`): Android's default SecureRandom (Conscrypt OpenSSLRandom; also SHA1PRNG without a provider on Android 7+) ignores setSeed: the constant seed has no effect. Remove it.

### Depends on Android/Play or a library owner

- LOW `QV-RSA` (Depends on Android/Play) on asset `RSA-PKCS1-1.5-SHA-256-3072` (`alg:rsa-pkcs1-1-5-sha-256-3072:0985c691467f6c08`): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `META-INF/ZOO-RELE.RSA JAR signature (upload key); META-INF/ZOO-RELE.RSA JAR signature (upload key)`.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:4c7d35e1d0bb55ac`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:58233fadcd79dedf`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:d1daca1ec5dc60bf`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.
- LOW `QV-TLS-KEX` (Depends on Android/Play) on asset `TLS` (`proto:tls-platform:ea7118c48d566069`): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server.

### Information

- INFO `SYM-OK` on asset `AES` (`alg:aes:0c70a96da5607a80`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-256` (`alg:aes-256:3079453204441955`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-CBC` (`alg:aes-cbc:baab5e2222e9ce4e`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-CBC` (`alg:aes-cbc:bdb509939c0d4c69`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-CFB128` (`alg:aes-cfb128:4ebb0a5ef82fb3cf`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-CTR` (`alg:aes-ctr:b7164b192e835464`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-GCM` (`alg:aes-gcm:908f024c75c58b64`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `AES-OFB` (`alg:aes-ofb:882f4c0599585252`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `ChaCha20` (`alg:chacha20:adaed6bf6ea9ab54`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SYM-OK` on asset `ChaCha20-Poly1305` (`alg:chacha20-poly1305:f6d6eff179d0b1a5`): Symmetric cipher with a key of 128 bits or more; no quantum action needed.
- INFO `SELF-SIG-INFO` on asset `ECDSA-P-384-SHA-384` (`alg:ecdsa-p-384-sha-384:5e1a216375769e4b`): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it.
- INFO `MAC-OK` on asset `HMAC-SHA-256` (`alg:hmac-sha-256:a26bc9d21ab4bf12`): HMAC with SHA-2 or SHA-3; no quantum action needed.
- INFO `MAC-OK` on asset `HMAC-SHA-384` (`alg:hmac-sha-384:8e017c6caa1c9284`): HMAC with SHA-2 or SHA-3; no quantum action needed.
- INFO `MAC-OK` on asset `HMAC-SHA-512` (`alg:hmac-sha-512:b03837f514877dae`): HMAC with SHA-2 or SHA-3; no quantum action needed.
- INFO `RNG-OK` on asset `platform-default` (`alg:platform-default:c511c3e030b773cd`): Random number generator built on a hash or block cipher; no quantum action needed.
- INFO `UNKNOWN-ALG` on asset `runtime` (`alg:runtime:33a59ce1ad5a152c`): Algorithm not classified by any rule.
- INFO `UNKNOWN-ALG` on asset `runtime` (`alg:runtime:d95a1d62ff9b074a`): Algorithm not classified by any rule.
- INFO `UNKNOWN-ALG` on asset `SHA-224` (`alg:sha-224:b1117f48243a71a1`): Algorithm not classified by any rule.
- INFO `HASH-OK` on asset `SHA-256` (`alg:sha-256:93cc15dd4bec740c`): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed.
- INFO `HASH-OK` on asset `SHA-384` (`alg:sha-384:fbfd7588e29bee53`): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed.
- INFO `RNG-OK` on asset `SHA1PRNG` (`alg:sha1prng:c73e2728c3f2ea1f`): Random number generator built on a hash or block cipher; no quantum action needed.
- INFO `UNKNOWN-ALG` on asset `X.509` (`alg:x-509:1f71ff5c34721523`): Algorithm not classified by any rule.

### Top 5 actions

1. HIGH `WEAK-TLS-LT12` on `TLS` (`proto:tls-platform:4c7d35e1d0bb55ac`): Enable only TLS 1.2 and TLS 1.3 on the socket or HTTP client (setEnabledProtocols or OkHttp ConnectionSpec), and remove older versions.
2. HIGH `WEAK-TLS-LT12` on `TLS` (`proto:tls-platform:d1daca1ec5dc60bf`): Enable only TLS 1.2 and TLS 1.3 on the socket or HTTP client (setEnabledProtocols or OkHttp ConnectionSpec), and remove older versions.
3. HIGH `WEAK-TLS-LT12` on `TLS` (`proto:tls-platform:ea7118c48d566069`): Enable only TLS 1.2 and TLS 1.3 on the socket or HTTP client (setEnabledProtocols or OkHttp ConnectionSpec), and remove older versions.
4. HIGH `FIND-HARDCODED-KEY` on `AES-128-bit-hardcoded-key` (`secret:aes-128-bit-hardcoded-key:c6e0e4b33f03a318`): Generate the key on the device in the Android Keystore, or fetch it from your server, and stop shipping it in the code.
5. HIGH `FIND-HARDCODED-KEY` on `AES-256-bit-hardcoded-key` (`secret:aes-256-bit-hardcoded-key:b50750c441e56df7`): Generate the key on the device in the Android Keystore, or fetch it from your server, and stop shipping it in the code.

### Dated deadlines

| Rule | Applies to | Deprecated | Disallowed | Jurisdiction |
|---|---|---|---|---|
| `LEGACY-SHA1-KDF` | PBKDF2 with SHA-1 | now | after 2030 | US federal systems (NIST page of 30 Dec 2026), reference |
| `LEGACY-SHA1-OTHER` | SHA-1 where it protects data, outside signatures | now | after 2030 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-EC` | EC key on P-224 or P-256 | now | after 2027 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-EC` | EC key on P-384 or P-521 | after 2028 | after 2032 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-ECDH` | ECDH, curve not known or not covered here; P-256 and P-384 have different dates | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-ECDSA` | ECDSA on P-384 or P-521 | after 2028 | after 2032 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-ECDSA` | ECDSA, curve not known or not covered here; P-256 and P-384 have different dates | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA under 2048 bits |  | now | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA encryption with PKCS\#1 v1.5 padding |  | now | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA encryption, padding not known or none | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA of 2048 bits or more, for signatures or OAEP | after 2028 | after 2032 | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-RSA` | RSA, key size not known | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |
| `QV-TLS-KEX` | TLS key exchange, depends on the group agreed with the server | not determined | not determined | US federal systems (NIST page of 30 Dec 2026), reference |

These NIST dates bind US federal systems; for others they are a reference. They are for new signatures, new keys and newly protected data. Deprecated means still allowed, with some risk. NIST still allows checking old signatures, recovering old keys and reading old data (legacy use).

## Assets


### Algorithms: `3DES` (`alg:3des:d78e295ca26a3657`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @89; base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @535` |
| Source | observed |

- MEDIUM `WEAK-3DES-ENC` (Plan (dated)): Triple DES encryption (or 2-key Triple DES in any use) is disallowed by NIST. What to do: Replace Triple DES with AES-256-GCM for new encryption and keep Triple DES only to decrypt old data. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 2 Table 1; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `3DES-CBC` (`alg:3des-cbc:8bf0f77d1eb87258`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @523` |
| Source | observed |

- MEDIUM `WEAK-3DES-ENC` (Plan (dated)): Triple DES encryption (or 2-key Triple DES in any use) is disallowed by NIST. What to do: Replace Triple DES with AES-256-GCM for new encryption and keep Triple DES only to decrypt old data. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 2 Table 1; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `3DES-ECB` (`alg:3des-ecb:cb97504096ea622d`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @79` |
| Source | observed |

- MEDIUM `WEAK-3DES-ENC` (Plan (dated)): Triple DES encryption (or 2-key Triple DES in any use) is disallowed by NIST. What to do: Replace Triple DES with AES-256-GCM for new encryption and keep Triple DES only to decrypt old data. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 2 Table 1; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `AES` (`alg:aes:0c70a96da5607a80`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @38; base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @87; base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @135 (+11 more)` |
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
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @692; base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @760; base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @803` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-CBC` (`alg:aes-cbc:baab5e2222e9ce4e`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @125` |
| Source | observed |

- MEDIUM `WEAK-STATIC-IV` (Plan (dated)): Constant IV/nonce. What to do: Generate a fresh random IV for every encryption and store it with the ciphertext. CWE: `CWE-329`. Sources: NIST SP 800-38A; NIST SP 800-38D; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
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
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @32; base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @819; base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @1233` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-CFB128` (`alg:aes-cfb128:4ebb0a5ef82fb3cf`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @966` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-CTR` (`alg:aes-ctr:b7164b192e835464`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @869; base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @1329` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-ECB` (`alg:aes-ecb:91d19c95a17fa604`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @1195` |
| Source | observed |

- MEDIUM `WEAK-AES-ECB` (Plan (dated)): AES in ECB mode leaks patterns of the plaintext. (Android default for bare "AES") What to do: Use AES-GCM with a fresh random IV for every encryption. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 3 initial public draft (Oct 2024) §2.2 Table 2: ECB disallowed for data encryption; NIST SP 800-38A; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-GCM` (`alg:aes-gcm:908f024c75c58b64`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @77; base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @1279; base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @1008` |
| Source | observed |

- HIGH `WEAK-STATIC-IV` (Fix before release): Constant IV/nonce. What to do: Generate a fresh random IV for every encryption and store it with the ciphertext. CWE: `CWE-329`. Sources: NIST SP 800-38A; NIST SP 800-38D; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- MEDIUM `WEAK-GCM-TAG` (Plan (dated)): GCM tag shorter than 96 bits (SP 800-38D allows 32/64 only under Appendix C limits). What to do: Use a 128-bit GCM tag. CWE: `CWE-327`. Sources: NIST SP 800-38D §5.2.1.2; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `AES-OFB` (`alg:aes-ofb:882f4c0599585252`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @917` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `Blowfish` (`alg:blowfish:efad8ff15b6736f7`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @40` |
| Source | observed |

- MEDIUM `WEAK-BLOWFISH` (Plan (dated)): Blowfish has a 64-bit block, so long messages under one key become unsafe; it is not a NIST block cipher. What to do: Replace Blowfish with AES-256-GCM. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 2 (Blowfish is not among the NIST block ciphers); RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `Blowfish-CBC` (`alg:blowfish-cbc:7da77f6fe815fed2`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @28` |
| Source | observed |

- MEDIUM `WEAK-BLOWFISH` (Plan (dated)): Blowfish has a 64-bit block, so long messages under one key become unsafe; it is not a NIST block cipher. What to do: Replace Blowfish with AES-256-GCM. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 2 (Blowfish is not among the NIST block ciphers); RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `ChaCha20` (`alg:chacha20:adaed6bf6ea9ab54`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @1160` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `ChaCha20-Poly1305` (`alg:chacha20-poly1305:f6d6eff179d0b1a5`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @1148` |
| Source | observed |

- INFO `SYM-OK` (Information): Symmetric cipher with a key of 128 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `EC-P-256` (`alg:ec-p-256:6fedd82cc8976d69`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @701` |
| Source | observed |

- LOW `QV-EC` (Plan (dated)): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm). What to do: Find out what this EC key is used for and plan a move to ML-DSA or ML-KEM (or a hybrid), with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `EC-P-384` (`alg:ec-p-384:e0af885185ef65d9`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `base/assets/certs/ca.pem PEM CERTIFICATE #1` |
| Source | observed |

- LOW `QV-EC` (Plan (dated)): Elliptic-curve key (use not determined) can be broken by a large quantum computer (Shor's algorithm). What to do: Find out what this EC key is used for and plan a move to ML-DSA or ML-KEM (or a hybrid), with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `ECDH` (`alg:ecdh:40acea44c4088c37`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @459` |
| Source | observed |

- MEDIUM `QV-ECDH` (Plan (dated)): Elliptic-curve key agreement (ECDH, X25519, X448 or classical HPKE/DHKEM) can be broken by a large quantum computer (Shor's algorithm). What to do: Plan a move to a hybrid key exchange such as X25519MLKEM768 (or ML-KEM), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `ECDSA-P-384-SHA-384` (`alg:ecdsa-p-384-sha-384:5e1a216375769e4b`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `base/assets/certs/ca.pem PEM CERTIFICATE #1` |
| Source | observed |

- LOW `QV-ECDSA` (Plan (dated)): ECDSA can be broken by a large quantum computer (Shor's algorithm). What to do: Plan a move from ECDSA to ML-DSA (or a composite ML-DSA signature), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- INFO `SELF-SIG-INFO` (Information): Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it. What to do: No action needed.

### Algorithms: `ECDSA-SHA-256` (`alg:ecdsa-sha-256:3ec1db58c66ff6eb`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @639` |
| Source | observed |

- LOW `QV-ECDSA` (Plan (dated)): ECDSA can be broken by a large quantum computer (Shor's algorithm). What to do: Plan a move from ECDSA to ML-DSA (or a composite ML-DSA signature), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `ECDSA-SHA-512` (`alg:ecdsa-sha-512:beef2b2896b7e591`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @504` |
| Source | observed |

- LOW `QV-ECDSA` (Plan (dated)): ECDSA can be broken by a large quantum computer (Shor's algorithm). What to do: Plan a move from ECDSA to ML-DSA (or a composite ML-DSA signature), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `HMAC-SHA-256` (`alg:hmac-sha-256:a26bc9d21ab4bf12`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @281; base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @291` |
| Source | observed |

- INFO `MAC-OK` (Information): HMAC with SHA-2 or SHA-3; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `HMAC-SHA-384` (`alg:hmac-sha-384:8e017c6caa1c9284`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `zoo-kotlin` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `zoo_feature/dex/classes.dex Lzoo/feature/FeatureActivity;->onCreate(Landroid/os/Bundle;)V @24; zoo_feature/dex/classes.dex Lzoo/feature/FeatureActivity;->onCreate(Landroid/os/Bundle;)V @36` |
| Source | observed |

- INFO `MAC-OK` (Information): HMAC with SHA-2 or SHA-3; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `HMAC-SHA-512` (`alg:hmac-sha-512:b03837f514877dae`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @681` |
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
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @235` |
| Source | observed |

- LOW `LEGACY-MD5-OTHER` (Plan (dated)): MD5 outside signatures and key derivation; acceptable only where collision resistance is not needed. What to do: Check that this use does not need collision resistance, and plan a move to SHA-256. CWE: `CWE-328`. Sources: NIST IR 8547 (final, Oct 2026).

### Algorithms: `PBEWithMD5AndDES` (`alg:pbewithmd5anddes:4baf469a7c037c21`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @919` |
| Source | observed |

- MEDIUM `WEAK-DES` (Plan (dated)): DES has a 56-bit key and can be broken today. What to do: Replace DES with AES-256-GCM and re-encrypt any stored data. CWE: `CWE-327`. Sources: NIST SP 800-131A Rev. 2; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `PBKDF2-SHA-1` (`alg:pbkdf2-sha-1:ff0cb7cd431512cd`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @983` |
| Source | observed |

- MEDIUM `WEAK-PBKDF-ITER` (Plan (dated)): PBKDF2 iteration count below the OWASP minimum for its hash (SHA-256 600 000, SHA-512 220 000, SHA-1 1 400 000). What to do: Raise the PBKDF2 iteration count to at least the OWASP minimum for the hash used, or move to Argon2id. CWE: `CWE-916`. Sources: OWASP Password Storage Cheat Sheet, PBKDF2 (read 2026-12-18); RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `LEGACY-SHA1-KDF` (Plan (dated)): SHA-1 in HMAC or key derivation. NIST's dates for HMAC and PBKDF2 with SHA-1: deprecated now, disallowed after 2030 (US federal reference). What to do: Plan a move to HMAC-SHA-256 (or PBKDF2/HKDF with SHA-256) before the end of 2030 (US federal reference). CWE: `CWE-328`. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; NIST IR 8547 (final, Oct 2026); NIST SP 800-131A Rev. 2.

### Algorithms: `platform-default` (`alg:platform-default:c511c3e030b773cd`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @874` |
| Source | observed |

- INFO `RNG-OK` (Information): Random number generator built on a hash or block cipher; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3; NIST SP 800-90A Rev. 1.
- INFO `RNG-SEED-SUPPLEMENTAL` (Plan (dated)): Android's default SecureRandom (Conscrypt OpenSSLRandom; also SHA1PRNG without a provider on Android 7+) ignores setSeed: the constant seed has no effect. Remove it. What to do: Remove the constant seed. Sources: hxxps://android-developers[.]googleblog[.]com/2016/06/security-crypto-provider-deprecated-in[.]html; Conscrypt OpenSSLRandom[.]engineSetSeed (M0-12).

### Algorithms: `RSA` (`alg:rsa:04041aa7bd43230c`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | NOT DETERMINED: key size |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @249` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @249`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA` (`alg:rsa:1f79fa0c1cd15cda`)

| Field | Value |
|---|---|
| Status | ACTION_REQUIRED |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | CHECK: could be weak |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @380` |
| Source | observed |

- MEDIUM `CHECK-RSA-RAW` (Plan (dated)): This RSA call adds no padding itself. That is safe only if the code pads the data first, as some signature libraries do. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @380`. What to do: Check that OAEP or PSS padding is applied before this call; otherwise use RSA-OAEP or RSA-PSS. Sources: NIST SP 800-131A Rev. 2.
- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @380`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-1024` (`alg:rsa-1024:b292c97846d0f39b`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | WEAK TODAY |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @735` |
| Source | observed |

- HIGH `WEAK-RSA-LT2048` (Fix before release): RSA key shorter than 2048 bits: weak today. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @735`. What to do: Use RSA keys of at least 2048 bits, and plan the move to ML-KEM or ML-DSA. CWE: `CWE-326`. Sources: NIST SP 800-131A Rev. 2; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @735`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-2048` (`alg:rsa-2048:1df1f75371fb69d4`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @710; base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @738` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @710; base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @738`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-3072` (`alg:rsa-3072:3e464a8fd7553d14`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `unattributed`, `zoo-kotlin` |
| Usage | CALLED, CONFIG |
| Confidence | HIGH |
| Evidence | `META-INF/ZOO-RELE.RSA JAR signature (upload key); base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @422` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `META-INF/ZOO-RELE.RSA JAR signature (upload key); base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @422`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-4096` (`alg:rsa-4096:74ef03ebd349319c`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `base/res/raw/pub.der DER object #1 @0` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `base/res/raw/pub.der DER object #1 @0`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-OAEP-SHA-1-MGF1-SHA-1` (`alg:rsa-oaep-sha-1-mgf1-sha-1:e7df7d0de0c045eb`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | NOT DETERMINED: key size |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @471` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @471`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-OAEP-SHA-256-MGF1-SHA-256` (`alg:rsa-oaep-sha-256-mgf1-sha-256:4f12f8a7c8a498c5`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | NOT DETERMINED: key size |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @513` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @513`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-PKCS1-1.5` (`alg:rsa-pkcs1-1-5:12cb5ee87d18637b`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | WEAK TODAY |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @437` |
| Source | observed |

- MEDIUM `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @437`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..
- MEDIUM `WEAK-RSA-PKCS1V15-ENC` (Plan (dated)): RSA encryption with PKCS\#1 v1.5 padding is open to padding-oracle attacks; NIST disallowed it after 2023. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @437`. What to do: Use RSA-OAEP with SHA-256 for key transport now, and plan the move to ML-KEM. CWE: `CWE-780`. Sources: NIST SP 800-131A Rev. 2 §6 Table 5: PKCS1-v1\_5 padding disallowed after 2023; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).

### Algorithms: `RSA-PKCS1-1.5-SHA-1` (`alg:rsa-pkcs1-1-5-sha-1:ac4d3cb49e18e52e`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | WEAK TODAY |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @597` |
| Source | observed |

- MEDIUM `WEAK-SHA1-SIG` (Plan (dated)): SHA-1 in a signature that is relied on; SHA-1 collisions are practical. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @597`. What to do: Sign with SHA-256 or stronger and stop accepting SHA-1-based signatures. CWE: `CWE-328`. Sources: NIST SP 800-131A Rev. 2; NIST IR 8547 (final, Oct 2026); RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @597`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-PKCS1-1.5-SHA-256-3072` (`alg:rsa-pkcs1-1-5-sha-256-3072:0985c691467f6c08`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | FINE TODAY, quantum-vulnerable |
| Highest severity | LOW |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `META-INF/ZOO-RELE.RSA JAR signature (upload key); META-INF/ZOO-RELE.RSA JAR signature (upload key)` |
| Source | observed |

- LOW `QV-RSA` (Depends on Android/Play): A large quantum computer could break RSA later (Shor's algorithm). This is about the future, not a weakness today. Found at: `META-INF/ZOO-RELE.RSA JAR signature (upload key); META-INF/ZOO-RELE.RSA JAR signature (upload key)`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `RSA-PSS-SHA-384-MGF1-SHA-384` (`alg:rsa-pss-sha-384-mgf1-sha-384:bb5508ff48e545aa`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| RSA today | NOT DETERMINED: key size |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @555` |
| Source | observed |

- LOW `QV-RSA` (Plan (dated)): A large quantum computer could break RSA later (Shor's algorithm). This is about the future. The scan could not read the key size. Confirm that it is at least 2048 bits. Found at: `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @555`. What to do: Plan a move to ML-KEM for key transport or ML-DSA for signatures (or a hybrid), and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM Technical Guidelines v2.0 §8.5.1; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Algorithms: `runtime` (`alg:runtime:33a59ce1ad5a152c`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @776` |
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
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @790; base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @1085` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Algorithms: `SHA-1` (`alg:sha-1:5af4f07de95bf363`)

| Field | Value |
|---|---|
| Status | LEGACY |
| Quantum status | UNKNOWN |
| Highest severity | LOW |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @269` |
| Source | observed |

- LOW `LEGACY-SHA1-OTHER` (Plan (dated)): SHA-1 outside signatures and key derivation. Where it protects data, NIST calls it deprecated now and disallows it after 2030 (US federal reference). What to do: Check that this use does not need collision resistance, and plan a move to SHA-256, before the end of 2030 where it protects data (US federal reference). CWE: `CWE-328`. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; NIST IR 8547 (final, Oct 2026); NIST SP 800-131A Rev. 2 §9.

### Algorithms: `SHA-224` (`alg:sha-224:b1117f48243a71a1`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @475` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Algorithms: `SHA-256` (`alg:sha-256:93cc15dd4bec740c`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @669` |
| Source | observed |

- HIGH `WEAK-DIGEST-AS-KDF` (Fix before release): A plain hash is used to derive a key; this is fast to brute-force. What to do: Derive keys with HKDF from a random secret, or with PBKDF2, scrypt or Argon2 from a password. CWE: `CWE-916`. Sources: NIST SP 800-132; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- INFO `HASH-OK` (Information): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `SHA-384` (`alg:sha-384:fbfd7588e29bee53`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @319` |
| Source | observed |

- HIGH `WEAK-DIGEST-AS-KDF` (Fix before release): A plain hash is used to derive a key; this is fast to brute-force. What to do: Derive keys with HKDF from a random secret, or with PBKDF2, scrypt or Argon2 from a password. CWE: `CWE-916`. Sources: NIST SP 800-132; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- INFO `HASH-OK` (Information): SHA-2 or SHA-3 hash of 256 bits or more; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3.

### Algorithms: `SHA1PRNG` (`alg:sha1prng:c73e2728c3f2ea1f`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @893` |
| Source | observed |

- INFO `RNG-OK` (Information): Random number generator built on a hash or block cipher; no quantum action needed. What to do: No action needed. Sources: NIST IR 8547 (final, Oct 2026) §4.1.3; NIST SP 800-90A Rev. 1.
- INFO `RNG-SEED-SUPPLEMENTAL` (Plan (dated)): Android's default SecureRandom (Conscrypt OpenSSLRandom; also SHA1PRNG without a provider on Android 7+) ignores setSeed: the constant seed has no effect. Remove it. What to do: Remove the constant seed. Sources: hxxps://android-developers[.]googleblog[.]com/2016/06/security-crypto-provider-deprecated-in[.]html; Conscrypt OpenSSLRandom[.]engineSetSeed (M0-12).

### Algorithms: `X.509` (`alg:x-509:1f71ff5c34721523`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | INFO |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | LOW |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @174` |
| Source | observed |

- INFO `UNKNOWN-ALG` (Information): Algorithm not classified by any rule. What to do: Check the algorithm name; if it is a real algorithm, report it so a rule can be added.

### Keys: `AES-128-bit-hardcoded-key` (`secret:aes-128-bit-hardcoded-key:c6e0e4b33f03a318`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @220` |
| Source | observed |

- HIGH `FIND-HARDCODED-KEY` (Fix before release): Hard-coded symmetric key: anyone with the APK can extract it. The key is low-entropy (guessable). What to do: Generate the key on the device in the Android Keystore, or fetch it from your server, and stop shipping it in the code. CWE: `CWE-321`. Sources: OWASP MASVS-CRYPTO.

### Keys: `AES-256-bit-hardcoded-key` (`secret:aes-256-bit-hardcoded-key:b50750c441e56df7`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @200` |
| Source | observed |

- HIGH `FIND-HARDCODED-KEY` (Fix before release): Hard-coded symmetric key: anyone with the APK can extract it. What to do: Generate the key on the device in the Android Keystore, or fetch it from your server, and stop shipping it in the code. CWE: `CWE-321`. Sources: OWASP MASVS-CRYPTO.

### Keys: `EC-384-public-key` (`key:ec-384-public-key:cbac0c8e46040431`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:ec-p-384:e0af885185ef65d9` |
| Highest severity | none |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `base/assets/certs/ca.pem PEM CERTIFICATE #1` |
| Source | observed |

- No rule hits.

### Keys: `HmacSHA256-128-bit-hardcoded-key` (`secret:hmacsha256-128-bit-hardcoded-key:1f6fec6f92ae611a`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Li;->a(Lzoo/MainActivity;)V @180` |
| Source | observed |

- HIGH `FIND-HARDCODED-KEY` (Fix before release): Hard-coded symmetric key: anyone with the APK can extract it. The key is low-entropy (guessable). What to do: Generate the key on the device in the Android Keystore, or fetch it from your server, and stop shipping it in the code. CWE: `CWE-321`. Sources: OWASP MASVS-CRYPTO.

### Keys: `pinned key sha1/Kw7VzxkK…` (`pin:sha1-pin:8b2db3399ca19614`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `unattributed` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @310` |
| Source | observed |

- MEDIUM `PIN-SHA1` (Plan (dated)): OkHttp pin uses a SHA-1 hash of the key. What to do: Replace sha1/ pins with sha256/ pins. CWE: `CWE-328`.

### Keys: `pinned key sha256/j3d0mD7Y…` (`pin:sha256-pin:5b06309b16dfa54a`)

| Field | Value |
|---|---|
| Status | UNKNOWN |
| Quantum status | UNKNOWN |
| Highest severity | none |
| Owner | `unattributed` |
| Usage | CONFIG |
| Confidence | MEDIUM |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @310` |
| Source | observed |

- No rule hits.

### Keys: `pinned key sha256/u7n6fnBR…` (`pin:sha256-pin:d2e30d6abde3b383`)

| Field | Value |
|---|---|
| Status | ACTION_REQUIRED |
| Quantum status | UNKNOWN |
| Highest severity | MEDIUM |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `base/res/xml/network_security_config.xml domain-config[1]` |
| Source | observed |

- MEDIUM `PIN-EXPIRY` (Plan (dated)): The pin-set expiration date is past or near. Pinning is disabled after 2027-05-01 (Android fails open). What to do: Move the pin-set expiration date forward and ship an update with current pins before the date passes. Sources: hxxps://developer[.]android[.]com/privacy-and-security/security-config.
- MEDIUM `PIN-NO-BACKUP` (Plan (dated)): The pin set has only one pin, so a key change on the server breaks the app. What to do: Add at least one backup pin for a key that is not in use yet. Sources: hxxps://developer[.]android[.]com/privacy-and-security/security-config; CA/Browser Forum ballot SC-081.

### Keys: `RSA-3072-public-key` (`key:rsa-3072-public-key:3529a6cb90282da4`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-3072:3e464a8fd7553d14` |
| Highest severity | none |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `META-INF/ZOO-RELE.RSA JAR signature (upload key)` |
| Source | observed |

- No rule hits.

### Keys: `RSA-4096-public-key` (`key:rsa-4096-public-key:dd1b500f16a4d7c4`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-4096:74ef03ebd349319c` |
| Highest severity | none |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `base/res/raw/pub.der DER object #1 @0` |
| Source | observed |

- No rule hits.

### Keys: `zoo_auth` (`keydef:zoo-auth:e0369b22c4330ead`)

| Field | Value |
|---|---|
| Status | QUANTUM_RESISTANT |
| Quantum status | QUANTUM_RESISTANT |
| Status inherited from | `alg:aes-256:3079453204441955` |
| Highest severity | none |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @760` |
| Source | observed |

- No rule hits.

### Keys: `zoo_rsa_default` (`keydef:zoo-rsa-default:8900c1010ca6322b`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-2048:1df1f75371fb69d4` |
| Highest severity | none |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @710` |
| Source | observed |

- No rule hits.

### Protocols: `TLS` (`proto:tls-platform:4c7d35e1d0bb55ac`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @575` |
| Source | observed |

- HIGH `WEAK-TLS-LT12` (Fix before release): The app explicitly asks for a TLS/SSL version below TLS 1.2. What to do: Enable only TLS 1.2 and TLS 1.3 on the socket or HTTP client (setEnabledProtocols or OkHttp ConnectionSpec), and remove older versions. CWE: `CWE-327`. Sources: RFC 8996; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Protocols: `TLS` (`proto:tls-platform:58233fadcd79dedf`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | MEDIUM |
| Owner | `unattributed`, `zoo-kotlin` |
| Usage | CALLED, CONFIG |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @122; base/res/xml/network_security_config.xml base-config; base/res/xml/network_security_config.xml domain-config[1] (+1 more)` |
| Source | observed |

- MEDIUM `NSC-CLEARTEXT` (Plan (dated)): Cleartext (unencrypted) HTTP traffic is permitted, explicitly or by default. What to do: Set cleartextTrafficPermitted="false" in the Network Security Config and use HTTPS for every host. CWE: `CWE-319`. Sources: hxxps://developer[.]android[.]com/privacy-and-security/security-config; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- MEDIUM `NSC-OVERRIDE-PINS` (Plan (dated)): The Network Security Config lets user-installed CAs bypass the pins (overridePins="true"). What to do: Remove overridePins="true", or limit it to a debug-overrides block. CWE: `CWE-295`. Sources: hxxps://developer[.]android[.]com/privacy-and-security/security-config.
- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Protocols: `TLS` (`proto:tls-platform:d1daca1ec5dc60bf`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @116` |
| Source | observed |

- HIGH `WEAK-TLS-LT12` (Fix before release): The app explicitly asks for a TLS/SSL version below TLS 1.2. What to do: Enable only TLS 1.2 and TLS 1.3 on the socket or HTTP client (setEnabledProtocols or OkHttp ConnectionSpec), and remove older versions. CWE: `CWE-327`. Sources: RFC 8996; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Protocols: `TLS` (`proto:tls-platform:ea7118c48d566069`)

| Field | Value |
|---|---|
| Status | WEAK_NOW |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | HIGH |
| Owner | `unattributed` |
| Usage | CALLED |
| Confidence | HIGH |
| Evidence | `base/dex/classes.dex Lj;->a(Lzoo/MainActivity;)V @603` |
| Source | observed |

- HIGH `WEAK-TLS-LT12` (Fix before release): The app explicitly asks for a TLS/SSL version below TLS 1.2. What to do: Enable only TLS 1.2 and TLS 1.3 on the socket or HTTP client (setEnabledProtocols or OkHttp ConnectionSpec), and remove older versions. CWE: `CWE-327`. Sources: RFC 8996; RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract).
- LOW `QV-TLS-KEX` (Depends on Android/Play): This scan found no setting for the TLS key-exchange group, so the TLS library, the device and the server choose it. A classical group, which a large quantum computer could break, cannot be ruled out. On 29 December 2026 Google announced a plan to prefer the post-quantum hybrid group X25519MLKEM768 in Android's own TLS on supported devices from Android 12, through Google Play system updates in January 2027. A TLS library shipped in the file does not get it. This scan cannot see the device or the server. What to do: Enable X25519MLKEM768 on your servers, test which group is negotiated on your oldest and newest supported devices, update any TLS library shipped in the file, and record the plan with a date. Sources: NIST Transition Timelines of 30 Dec 2026, hxxps://csrc[.]nist[.]gov/projects/crypto-transitions/timelines; hxxps://developer[.]android[.]com/blog/posts/securing-androids-network-connections-for-the-quantum-era; RBI Q-SAFE committee report (open for comments until 22 Dec 2026; read via press): baseline CBOM by end 2027, high-priority migration by end 2028, full migration by end 2029. Proposed; not binding until RBI issues directions..

### Certificates: `apk-upload-signer:497aa10143a3c4ee` (`cert:droidcbom-zoo-release-test-key:43d8eb947a97abd9`)

| Field | Value |
|---|---|
| Status | QUANTUM_VULNERABLE |
| Quantum status | QUANTUM_VULNERABLE |
| Status inherited from | `alg:rsa-3072:3e464a8fd7553d14` |
| Highest severity | none |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `META-INF/ZOO-RELE.RSA JAR signature (upload key)` |
| Source | observed |

- No rule hits.

### Certificates: `droidcbom zoo expired test CA` (`cert:droidcbom-zoo-expired-test-ca:f1ba4e2570d81fb9`)

| Field | Value |
|---|---|
| Status | ACTION_REQUIRED |
| Quantum status | QUANTUM_VULNERABLE |
| Highest severity | MEDIUM |
| Owner | `zoo-kotlin` |
| Usage | CONFIG |
| Confidence | HIGH |
| Evidence | `base/assets/certs/ca.pem PEM CERTIFICATE #1` |
| Source | observed |

- MEDIUM `CERT-EXPIRED` (Plan (dated)): An embedded, trusted or pinned certificate has expired. What to do: Replace the expired certificate with a current one, or remove it if it is no longer used. CWE: `CWE-298`.

## Library capabilities (not evidence of use)

- `Bouncy Castle 1.70` contains `AES`, `ChaCha20-Poly1305`, `ECDSA`, `ML-KEM-768`, `RSA`
- Component note MEDIUM `FIND-KEYSTORE-CONST-PW` on `unattributed`: A key store is opened with a constant password written in the code. What to do: Keep keys in the Android Keystore, which needs no password, or derive the password at run time instead of writing it in the code.

## Protector findings

No protector findings. These are kept out of the app's counts.

## Coverage

Coverage: REDUCED (100.00% of code bytes analysed: 25520 of 25520 bytes). Scan complete: yes.

This inventory is a lower bound.

| Signal | Affects | Detail |
|---|---|---|
| `CODE-SHARE` | note | `100.00% of code bytes analysed (25520 of 25520)` |
| `OBF-REFLECTION` | REDUCED | `2 reflection call sites in 60 methods` |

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

Generated by CBOMatic `0.1.0-dev` with rule pack `2027.01.0` on reproducible build, evaluated as of 2027-04-16, from static analysis of `zoo-kotlin-r8.aab` (SHA-256 `f92be923afef30ce49613428c864ff41bcfe431b2c63f04b53f0f0e6a14b410d`). Coverage: REDUCED (100.00% of code bytes analysed). Artefact role: `unknown`. Non-default options: none. This is an inventory aid, not an audit opinion or a certification. Field layout follows CERT-In Technical Guidelines on SBOM/QBOM/CBOM/AIBOM/HBOM v2.0, Table 9; CBOMatic is not affiliated with or endorsed by CERT-In, SBI or any bank. Fields marked 'declared' are the vendor's statements.

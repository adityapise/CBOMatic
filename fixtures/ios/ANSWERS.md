# CryptoProbe answer key

CryptoProbe is a small unsigned iOS test app with known cryptography calls. It is used to check how much a static
reader can find in an iOS binary. This key was written on 2026-12-28, before the first build. It is not edited
afterwards: a correction is a new dated line under "Corrections".

It holds no real keys (all keys are random at run time), talks to no server and uses `example.com` names only.

## Columns

- **expected** is the most a static reader of the stripped app can be expected to prove:
  - `none`: nothing should be reported as a use;
  - `imported`: the function or type is in the import list;
  - `called`: also a call site in the code;
  - `argument`: also the listed arguments are constants at the call site and can be read.
- **trap** is `yes` when reporting a use (or a reachable use) would be a false alarm.
- "run time" means the value must be reported as unknown, never guessed.

The file is the source file, the function is the method that holds the call. The compiler may inline a function
into its caller; the call still counts.

## App, C and Objective-C (`CryptoProbe`)

| id | file | function | API | algorithm | arguments | expected | trap |
|---|---|---|---|---|---|---|---|
| C01 | CommonCryptoProbe.m | +aesCbc | CCCrypt | AES-256-CBC | op=0, alg=0, options=1 (PKCS7), keyLength=32 | argument | no |
| C02 | CommonCryptoProbe.m | +desEcb | CCCrypt | DES-ECB | op=0, alg=1, options=3 (PKCS7, ECB), keyLength=8 | argument | no |
| C03 | CommonCryptoProbe.m | +runtimeChoice | CCCrypt | AES-128-CBC or DES-CBC | op=0, alg and keyLength run time, options=1 | called; algorithm run time | no |
| C04 | CommonCryptoProbe.m | +tripleDes | CCCryptorCreate | 3DES-CBC | op=0, alg=2, options=1, keyLength=24 | argument | no |
| C05 | CommonCryptoProbe.m | +rc4 | CCCryptorCreate | RC4 | op=0, alg=4, options=0, keyLength=16 | argument | no |
| C06 | CommonCryptoProbe.m | +md5 | CC_MD5 | MD5 | | called | no |
| C07 | CommonCryptoProbe.m | +sha1 | CC_SHA1 | SHA-1 | | called | no |
| C08 | CommonCryptoProbe.m | +hmacSha256 | CCHmac | HMAC-SHA-256 | alg=2, keyLength=32 | argument | no |
| C09 | CommonCryptoProbe.m | +pbkdf2 | CCKeyDerivationPBKDF | PBKDF2-HMAC-SHA-256 | alg=2, prf=3, rounds=1000, derivedKeyLen=32 | argument | no |
| C10 | KeyProbe.m | +rsa1024 | SecKeyCreateRandomKey | RSA-1024 | type and size are in a dictionary, not call arguments | called; argument only if the dictionary is followed | no |
| C11 | KeyProbe.m | +ecP256 | SecKeyCreateRandomKey | EC P-256 | type and size are in a dictionary, not call arguments | called; argument only if the dictionary is followed | no |

## App, Swift (`CryptoProbe`)

Swift calls appear as imports of mangled CryptoKit symbols. The algorithm is in the symbol name. Parts of CryptoKit
are inlinable, so an import may name a generic part (for example of `HashFunction`) rather than the method in the
source.

| id | file | function | API | algorithm | arguments | expected | trap |
|---|---|---|---|---|---|---|---|
| S01 | SwiftCrypto.swift | aesGcm() | AES.GCM.seal | AES-256-GCM | key size .bits256 | called; key size not required | no |
| S02 | SwiftCrypto.swift | chaChaPoly() | ChaChaPoly.seal | ChaCha20-Poly1305 | key size .bits256 | called | no |
| S03 | SwiftCrypto.swift | p256() | P256.Signing.PrivateKey, signature(for:), isValidSignature | ECDSA P-256 | | called | no |
| S04 | SwiftCrypto.swift | curve25519() | Curve25519.KeyAgreement | X25519 | | called | no |
| S05 | SwiftCrypto.swift | sha256() | SHA256.hash | SHA-256 | | called | no |
| S06 | SwiftCrypto.swift | md5() | Insecure.MD5.hash | MD5 | | called | no |
| S07 | PostQuantum.swift | mlkem768() | MLKEM768, encapsulate, decapsulate | ML-KEM-768 | iOS 26 and later | called | no |
| S08 | PostQuantum.swift | mldsa65() | MLDSA65, signature(for:), isValidSignature | ML-DSA-65 | iOS 26 and later | called | no |
| S09 | PostQuantum.swift | xwing() | XWingMLKEM768X25519, encapsulate, decapsulate | X-Wing (ML-KEM-768 + X25519) | iOS 26 and later | called | no |

## Embedded framework (`ProbeKit`)

| id | file | function | API | algorithm | arguments | expected | trap |
|---|---|---|---|---|---|---|---|
| F01 | ProbeKit.swift | sha384() | CC_SHA384 | SHA-384 | | called | no |
| F02 | ProbeKit.swift | aesEcb() | CCCrypt (from Swift) | AES-128-ECB | op=0, alg=0, options=3 (PKCS7, ECB), keyLength=16 | argument | no |
| F03 | ProbeKit.swift | hmacSha384() | HMAC<SHA384> | HMAC-SHA-384 | | called | no |

## Traps (`CryptoProbe`)

| id | file | function | API | algorithm | arguments | expected | trap |
|---|---|---|---|---|---|---|---|
| T01 | Traps.m | class DESHelper, -encrypt: | none (reverses the bytes) | none | | none | yes |
| T02 | Traps.m | CPUnusedTransform | none (text "DES/ECB" that nothing reads) | none | | none | yes |
| T03 | Traps.m | CPNeverCalledKept() | CC_SHA512 | SHA-512 | kept on purpose with `__attribute__((used))` | called, but not reachable | yes |
| T04 | Traps.m | CPNeverCalledStripped() | CC_SHA224 | SHA-224 | plain function, the linker should remove it | none (no CC_SHA224 import) | yes |
| T05 | Traps.swift | class BlowfishVault, seal(_:) | none (XOR with a constant) | none | | none | yes |

## Info.plist

| id | entry | value | expected |
|---|---|---|---|
| P01 | NSAppTransportSecurity > NSExceptionDomains > legacy.example.com | NSExceptionAllowsInsecureHTTPLoads = true, NSExceptionMinimumTLSVersion = TLSv1.0 | one ATS exception: cleartext HTTP and TLS 1.0 |
| P02 | NSAppTransportSecurity > NSPinnedDomains > api.example.com | one leaf identity, SPKI-SHA256-BASE64 of 32 zero bytes (a dummy), no subdomains | one pinned domain |

## Corrections

- 2026-12-28 (after the first builds, see RESULTS.md). The text above the Swift table says "The algorithm is in the
  symbol name". That is not true for generic calls. S05, S06 and F03 import generic functions (of `HashFunction` and
  `HMAC`); the hash is named only by a type metadata or conformance symbol next to them. The rows stand.
- 2026-12-28. S05, S06: the column "API" names `hash(data:)`. No build imports it; it is inlined into
  `HashFunction` init, update and finalize. S03: `P256.Signing.PrivateKey()` is imported as
  `init(compactRepresentable:)`. The expected levels stand.
- 2026-12-28. T03: the call site is a tail jump (`b`), not `bl`. The expected level stands.

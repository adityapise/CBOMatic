# Crypto-zoo cases (DESIGN A.11)

One row per case number; `jv<n>` (zoo-java) and `kt<n>` (zoo-kotlin) are the same case. **Every case produces asset
identities that no other case in the same app produces**, so findings can be matched to cases even when R8 renames
the classes. `CasesUniqueTest` (main suite, `:cli`) reads the table below and fails on a shared identity; it also
fails when a §5.1.4 sink row or a §5.1.2 row-1/row-2 source has no positive case.

**Identity** is the canonical identity key of DESIGN §6.2 / A.2 (`|`-joined, lower-case). Several identities are
separated by `; `. Placeholders, used where DESIGN does not fix the raw text: `<runtime>` = runtime-determined value,
`<platform-default>` = the API takes no algorithm. Non-asset identities: `rule|<ID>` (code finding on the platform TLS
protocol asset), `absent|<ID>|<what>` (negative assertion), `note|<ID>|<owner>` (component note), `comp|<kind>|<name>`
(component).

**Kind**: `positive`, `negative` (the case must stay unresolved), `miss` (expected v0.1 miss, listed in `knownMisses`;
it also lists the runtime asset v0.1 reports instead), `fp` (known false-positive check, §10 #5), `config` (resource
only), `dup:<n>` (deliberately the SAME identity as case `<n>`: one asset, more occurrences).

**Sinks** (DESIGN §5.1.4 rows): `S-GETINSTANCE` (`Cipher` … `KeyStore.getInstance`), `S-KEYGENSPEC`
(`KeyGenParameterSpec.Builder`), `S-SECRETKEYSPEC`, `S-IVSPEC` (`IvParameterSpec`, `GCMParameterSpec`), `S-PBE`
(`PBEKeySpec`, PBE `SecretKeyFactory`), `S-SECURERANDOM`, `S-KEYSTORE-LOAD`, `S-SSL` (`SSLContext`, `SSLParameters`,
`SSLSocket`, trust managers, hostname verifiers), `S-MATERIAL` (`X509EncodedKeySpec`, `PKCS8EncodedKeySpec`,
`CertificateFactory`), `S-TINK` (Tink templates and type URLs), `S-DIGEST-KDF` (`MessageDigest.digest` into
`SecretKeySpec`).

**Sources** (DESIGN §5.1.2): row 1 `R1-CONST`, `R1-CONCAT`, `R1-STRINGBUILDER`, `R1-STRING-CONCAT`, `R1-ZERO-ARRAY`,
`R1-ARRAY-DATA` (`fill-array-data`), `R1-FILLED-ARRAY` (`filled-new-array` or `new-array` + constant stores),
`R1-OR-INT`, `R1-GETBYTES`, `R1-TOCHARARRAY`, `R1-DEVICE-ID`; row 2 `R2-STATIC-INLINED`, `R2-CLINIT`.

**Shared asset (by design of the identity scheme, not a case collision).** The platform TLS protocol asset
`proto|tls|platform|platform-default|platform-default` is ONE asset in every zoo app: case 055 creates it (`"SSL"` /
`"TLS"`), the NSC of case 050 configures it (no versions in the NSC, so the same identity), and the code findings of
cases 045 and 047 attach to it (§7.1: "rule hits on the protocol asset of the affected stack"). The table lists it only
under 055; the expected yaml asserts it in full on the 055 entry and the others name it with `sameAssetAs`.

Cases 053 and 054 exist only in zoo-kotlin. Case 053 is asserted on `zoo-kotlin-debug.apk` only; case 054 on
`zoo-kotlin-r8.aab` only. Ground truth per artefact: `../expected/<artefact>.expected.yaml`.

| Case | Lang | Kind | Sinks | Sources | Identity | Shape |
|---|---|---|---|---|---|---|
| 001 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|aes-128-gcm\|ae\|128\|-\|gcm\|-\|-` | `Cipher.getInstance("AES/GCM/NoPadding")`, 128-bit key |
| 002 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|aes-192-cbc\|block-cipher\|192\|-\|cbc\|pkcs7\|-` | `AES/CBC/PKCS5Padding`, 192-bit key |
| 003 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|aes-128-ecb\|block-cipher\|128\|-\|ecb\|pkcs7\|-` | bare `"AES"` → ECB (DEFAULTED_MODE) |
| 004 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|chacha20-poly1305\|ae\|256\|-\|-\|-\|-` | `ChaCha20/Poly1305/NoPadding` |
| 005 | both | positive | S-GETINSTANCE | R1-CONCAT | `alg\|aes-128-ctr\|block-cipher\|128\|-\|ctr\|-\|-` | `"AES/" + mode + "/NoPadding"` (StringBuilder in DEX) |
| 006 | both | positive | S-GETINSTANCE | R1-STRINGBUILDER | `alg\|aes-128-cfb128\|block-cipher\|128\|-\|cfb\|-\|-` | explicit `StringBuilder` → `AES/CFB/NoPadding` |
| 007 | both | positive | S-GETINSTANCE | R1-STRING-CONCAT | `alg\|aes-128-ofb\|block-cipher\|128\|-\|ofb\|-\|-` | `String.concat` → `AES/OFB/NoPadding` |
| 008 | both | positive | S-GETINSTANCE | R2-STATIC-INLINED | `alg\|aes-192-ctr\|block-cipher\|192\|-\|ctr\|-\|-` | `static final` / `const val` in another class (compiler-inlined) |
| 009 | both | positive | S-GETINSTANCE | R2-CLINIT | `alg\|aes-256-ctr\|block-cipher\|256\|-\|ctr\|-\|-` | blank `static final` set in `<clinit>` / Kotlin `object` non-const `val` |
| 010 | both | positive | S-GETINSTANCE | R2-CLINIT | `alg\|aes-128-cbc\|block-cipher\|128\|-\|cbc\|pkcs7\|-` | non-final static field / companion `val`, one constant write in `<clinit>` |
| 011 | both | negative | S-GETINSTANCE | R2-CLINIT | `alg\|<runtime>\|mac\|runtime\|-\|-\|-\|-` | static field written in `<clinit>` and in a method → runtime (Mac) |
| 012 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|rsa-1024\|other\|1024\|-\|-\|-\|-` | `KeyPairGenerator` RSA + `initialize(1024)` |
| 013 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|ec-p-256\|other\|256\|nist/p-256\|-\|-\|-` | `KeyPairGenerator` EC + `ECGenParameterSpec("secp256r1")` |
| 014 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|hmac-sha-512\|mac\|runtime\|-\|-\|-\|sha-512` | `KeyGenerator` HmacSHA512 |
| 015 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|ecdsa-sha-256\|signature\|runtime\|-\|-\|-\|sha-256` | `Signature` SHA256withECDSA |
| 016 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|rsa-pkcs1-1.5-sha-1\|signature\|runtime\|-\|-\|pkcs1v15\|sha-1` | `Signature` SHA1withRSA |
| 017 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|rsa-pss-sha-384-mgf1-sha-384\|signature\|runtime\|-\|-\|other\|sha-384` | `Signature` SHA384withRSA/PSS |
| 018 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|rsa-oaep-sha-256-mgf1-sha-256\|pke\|runtime\|-\|-\|oaep\|sha-256` | `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` (MGF1 per M0 F2) |
| 019 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|rsa-oaep-sha-1-mgf1-sha-1\|pke\|runtime\|-\|-\|oaep\|sha-1` | `RSA/ECB/OAEPPadding` |
| 020 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|rsa-pkcs1-1.5\|pke\|runtime\|-\|-\|pkcs1v15\|-; alg\|rsa-3072\|other\|3072\|-\|-\|-\|-` | `RSA/ECB/PKCS1Padding` + `init(ENCRYPT_MODE)`; key from KPG RSA 3072 |
| 021 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|rsa\|pke\|runtime\|-\|-\|raw\|-` | `RSA/ECB/NoPadding` |
| 022 | both | positive | S-GETINSTANCE, S-SECRETKEYSPEC, S-DIGEST-KDF | R1-GETBYTES | `alg\|sha-384\|hash\|runtime\|-\|-\|-\|-` | SHA-384 of a constant → `SecretKeySpec` (digest as KDF) |
| 023 | both | positive | S-GETINSTANCE | R1-CONST | `alg\|sha-1\|hash\|runtime\|-\|-\|-\|-; alg\|hmac-sha-256\|mac\|runtime\|-\|-\|-\|sha-256` | SHA-1 output into `Mac.update` (integrity) |
| 024 | both | fp | S-GETINSTANCE | R1-CONST | `alg\|md5\|hash\|runtime\|-\|-\|-\|-` | MD5 cache key in package `okhttp3.internal.cache` (allowlisted): LEGACY-MD5-OTHER at INFO only (§10 #5) |
| 025 | both | positive | S-SECRETKEYSPEC | R1-ARRAY-DATA | `secret\|aes\|16\|low-entropy\|app\|javax.crypto.spec.secretkeyspec.<init>` | literal 16-byte sequential AES key |
| 026 | both | positive | S-SECRETKEYSPEC | R1-ARRAY-DATA | `secret\|aes\|32\|4c19c5d689d73eb408f31fb9ef2f5e669762600f77cbffb43f704ba0a1a06587` | literal 32-byte high-entropy AES key |
| 027 | both | positive | S-SECRETKEYSPEC | R1-GETBYTES | `secret\|hmacsha256\|16\|low-entropy\|app\|javax.crypto.spec.secretkeyspec.<init>` | `"1234567890123456".getBytes()` as HmacSHA256 key (leak canary) |
| 028 | both | positive | S-GETINSTANCE, S-IVSPEC | R1-ZERO-ARRAY | `alg\|aes-256-cbc\|block-cipher\|256\|-\|cbc\|-\|-` | `IvParameterSpec(new byte[16])` under `AES/CBC/NoPadding` |
| 029 | both | positive | S-GETINSTANCE, S-IVSPEC | R1-ARRAY-DATA | `alg\|aes-192-gcm\|ae\|192\|-\|gcm\|-\|-` | `GCMParameterSpec(96, constIv)` |
| 030 | both | positive | S-GETINSTANCE, S-IVSPEC | R1-CONST | `alg\|aes-256-cbc\|block-cipher\|256\|-\|cbc\|pkcs7\|-` | IV and key from the same array |
| 031 | both | positive | S-GETINSTANCE, S-IVSPEC | R1-CONST | `alg\|aes-256-gcm\|ae\|256\|-\|gcm\|-\|-` | `GCMParameterSpec(64, …)` |
| 032 | both | positive | S-GETINSTANCE, S-PBE | R1-CONST, R1-TOCHARARRAY | `alg\|pbkdf2-sha-1\|kdf\|runtime\|-\|-\|-\|sha-1` | `PBEKeySpec(pw, salt, 1000, 256)` + PBKDF2WithHmacSHA1 |
| 033 | both | positive | S-GETINSTANCE, S-PBE | R1-CONST | `alg\|PBEWithMD5AndDES\|kdf\|runtime\|-\|-\|-\|md5` | `SecretKeyFactory` PBEWithMD5AndDES |
| 034 | both | positive | S-SECURERANDOM | R1-CONST | `alg\|SHA1PRNG\|drbg\|runtime\|-\|-\|-\|-` | `SecureRandom.getInstance("SHA1PRNG")` + `setSeed(const)` |
| 035 | both | positive | S-SECURERANDOM | R1-GETBYTES | `alg\|<platform-default>\|drbg\|runtime\|-\|-\|-\|-` | `new SecureRandom(seed)` |
| 036 | both | positive | S-KEYSTORE-LOAD | R1-TOCHARARRAY | `note\|FIND-KEYSTORE-CONST-PW\|app` | `KeyStore.getInstance("PKCS12").load(stream, "changeit".toCharArray())` |
| 037 | both | positive | S-KEYGENSPEC, S-GETINSTANCE | R1-OR-INT | `keydef\|zoo_auth\|alg\|aes-256-gcm\|ae\|256\|-\|gcm\|-\|-; alg\|aes-256\|block-cipher\|256\|-\|-\|-\|-` | `KeyGenParameterSpec.Builder("zoo_auth", ENCRYPT or DECRYPT)`, `setKeySize(256)`, StrongBox |
| 038 | both | positive | S-KEYGENSPEC, S-GETINSTANCE | R1-CONST | `keydef\|zoo_rsa_default\|alg\|rsa-2048\|other\|2048\|-\|-\|-\|-; alg\|rsa-2048\|other\|2048\|-\|-\|-\|-` | second alias, no `setKeySize` → Keystore default RSA 2048 (M0 F4) |
| 039 | both | positive | S-GETINSTANCE, S-SECRETKEYSPEC, S-DIGEST-KDF | R1-DEVICE-ID | `alg\|sha-256\|hash\|runtime\|-\|-\|-\|-` | `Settings.Secure` `android_id` → SHA-256 → `SecretKeySpec` |
| 040 | both | positive | S-SSL | R1-CONST, R1-FILLED-ARRAY | `proto\|tls\|platform\|tlsv1,tlsv1.1,tlsv1.2\|platform-default` | `SSLContext.getInstance("TLSv1.1")` + `setEnabledProtocols({"TLSv1","TLSv1.2"})` |
| 041 | both | miss | S-GETINSTANCE | - | `alg\|3des-168-cbc\|block-cipher\|168\|-\|cbc\|pkcs5\|-; alg\|<runtime>\|unknown\|runtime\|-\|-\|-\|-` | algorithm from a getter (v0.2) |
| 042 | both | miss | S-GETINSTANCE | - | `alg\|ecdsa-sha-512\|signature\|runtime\|-\|-\|-\|sha-512; alg\|<runtime>\|signature\|runtime\|-\|-\|-\|-` | algorithm through a wrapper parameter (v0.2) |
| 043 | both | miss | S-GETINSTANCE | - | `alg\|sha-224\|hash\|runtime\|-\|-\|-\|-; alg\|<runtime>\|hash\|runtime\|-\|-\|-\|-` | algorithm from an enum constructor (v0.2) |
| 044 | both | miss | S-GETINSTANCE | - | `alg\|ecdh\|key-agree\|runtime\|-\|-\|-\|-; alg\|<runtime>\|key-agree\|runtime\|-\|-\|-\|-` | instance field set in `<init>` (row 3, v0.2) |
| 045 | both | positive | S-SSL | - | `rule\|FIND-TRUST-ALL` | trust-all `X509TrustManager` (empty `checkServerTrusted`) |
| 046 | both | fp | S-SSL | - | `absent\|FIND-TRUST-ALL\|delegating` | delegating trust manager (must NOT fire) |
| 047 | both | positive | S-SSL | - | `rule\|FIND-HOSTNAME-ALL` | `HostnameVerifier` returning `true` (Kotlin lambda / Java anonymous class) |
| 048 | both | positive | - | - | `comp\|library\|bouncy-castle` | `Security.insertProviderAt(BouncyCastleProvider(), 1)`, 3-class stub under `zoo.shade.bc` |
| 049 | both | positive | S-TINK | R1-CONST | `comp\|library\|tink` | Tink type URL `type.googleapis.com/google.crypto.tink.AesGcmKey` |
| 050 | both | config | - | - | `pin\|sha256\|u7n6fnBRmWnpSf9YC+tZ5xSTmcvw6W6VqUxkdenTesQ=` | `res/xml/network_security_config.xml`: one pin (exp. 2027-05-01), cleartext domain, `overridePins` |
| 051 | both | positive | - | R1-CONST | `pin\|sha256\|j3d0mD7YECyg9RAVAt4lDbc48kkIQBTf0TVgyCH1FIk=; pin\|sha1\|Kw7VzxkKgbhCVUza0jnBnGCIY3U=` | OkHttp-style `"sha256/…="` and `"sha1/…="` constants |
| 052 | both | positive | S-MATERIAL, S-GETINSTANCE | - | `cert\|40de0dde954dfbd31cd087053bd3ebadf0e26b257b026029579ebcbe8d426438; key\|rsa\|10c1905064069fc3c6f6191035086941e61120eaa3ce83090dcba58072a4dfa1; alg\|rsa\|other\|runtime\|-\|-\|-\|-` | `assets/certs/ca.pem` (expired CA) and `res/raw/pub.der` via `CertificateFactory` / `X509EncodedKeySpec` |
| 053 | kt | dup:001 | S-GETINSTANCE | R1-CONST | `alg\|aes-128-gcm\|ae\|128\|-\|gcm\|-\|-` | copy of kt001 in `classes2.dex` (zoo-kotlin debug only; owner decision 2026-12-18) |
| 054 | kt | positive | S-GETINSTANCE | R1-CONST | `alg\|hmac-sha-384\|mac\|runtime\|-\|-\|-\|sha-384` | `Mac` HmacSHA384 in the dynamic-feature module (AAB only) |
| 055 | both | fp | S-SSL | R1-CONST | `proto\|tls\|platform\|platform-default\|platform-default` | `SSLContext.getInstance("TLS")`: no WEAK-TLS-LT12 on the platform-default asset; `("SSL")` at minSdk 24 is its own asset `proto\|tls\|platform\|sslv3,tlsv1,tlsv1.1,tlsv1.2\|platform-default` with WEAK-TLS-LT12 (SSLv3 on API 24–25, M0-10 F15; owner decision 19 Dec 2026) |
| 056 | both | positive | S-GETINSTANCE, S-SECRETKEYSPEC | R1-CONST | `alg\|blowfish-cbc\|block-cipher\|128\|-\|cbc\|pkcs5\|-; alg\|3des-112-ecb\|block-cipher\|112\|-\|ecb\|pkcs5\|-` | Blowfish/CBC; DESede with a 16-byte (2-key) key |

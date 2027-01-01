# What a scan of demo-react-native.apk has to say

Written by hand from the sources, before the first scan.

The bundle is the real Metro build of the CBOMatic test app for the library calls
(`analyzers/src/test/resources/js-libraries/metro`, Metro 0.81.5, React Native 0.76.9 preset, inline requires,
crypto-js 4.2.0, node-forge 1.4.0, jsencrypt 3.5.4), compiled to Hermes bytecode 96 with `-O -g0`. `T` numbers are the
call markers in those sources.

## Calls in the bundle

All have confidence MEDIUM: `one-file.js` hands out the libraries as a whole, so other code may change them.

| Call | Finding |
|---|---|
| T01, T04, T11 `AES.encrypt` | AES, encrypt, key size and mode not determined (see below) |
| T05, T14 `AES.decrypt` | AES, decrypt, key size and mode not determined (see below) |
| T02 `HmacSHA256` | HMAC-SHA-256 |
| T03 `DES.encrypt` | DES, mode not determined |
| T06 `sha256` (the default import of `crypto-js/sha256`) | SHA-256 |
| T07 `TripleDES.encrypt` | DESede (3DES), mode not determined |
| T08 `PBKDF2` | PBKDF2, 1000 iterations, hash not determined (the defaults differ between versions) |
| T12 `RC4.encrypt` | RC4 |
| T13 `Rabbit.encrypt` | Rabbit |
| T21 `createCipher('AES-CBC')` | AES, CBC, encrypt, key size not determined |
| T31 `createDecipher('AES-GCM')` | AES, GCM, decrypt, key size not determined |
| T22 `generateKeyPair({ bits: 1024 })` | RSA 1024 |
| T32 `generateKeyPair(2048)` | RSA 2048 |
| T24 `pkcs5.pbkdf2(..., 1000, 16, marker)` | PBKDF2, 1000 iterations, hash not determined (the fifth argument is the marker text) |
| T43, T44, T52 JSEncrypt `encrypt` | RSA with PKCS#1 v1.5 padding (`RSA-PKCS1-1.5`), encrypt |

That is 20 findings for 24 marked calls. T41, T42 and T51 (`new JSEncrypt`, `setPublicKey`) say nothing by themselves.
No key in these calls is a constant: all are parameters.

The app does run CBC and PKCS7 in T01, T03, T04, T05, T07, T11 and T14: crypto-js ignores a text as options. The scan
does not follow this and claims no mode: a gap of the scan. T13 `Rabbit` and T12 `RC4` have no mode.

The scan also reports the component note `JS-CRYPTOJS-PASSPHRASE` on crypto-js and `CERT-DEBUG-SIGNER`: the APK is signed
with the public debug key of the test files.

## Notes

`HERMES-NOT-FOLLOWED`, level REDUCED, one for each library:

| Note | Uses |
|---|---|
| 1 use of crypto-js | `one-file.js` returns `crypto-js/crypto-js` |
| 3 uses of node-forge | T23 `md.sha256.create` (no rule), and `one-file.js` returns `forge.min` and `forge.all.min` |
| 2 uses of jsencrypt | `one-file.js` returns `jsencrypt` and `jsencrypt.min` |

**Corrected after the first scan** (an error of this page, not of the scan): it first said only the note for T23 and
forgot that a library that is returned is a use that cannot be followed.

## Activity

`MainActivity`: one AES key of 256 bits in the Android Keystore and one `AES/GCM/NoPadding` encryption.
The APK is signed with the zoo debug key (RSA).

## Coverage

The bundle is far larger than the DEX: level MINIMAL, exit 5, signals `FRAMEWORK-RN`, `CODE-SHARE` and
`HERMES-NOT-FOLLOWED`.

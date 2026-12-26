# Field mapping for filling in a CBOM by hand

This page lists the 30 fields of CERT-In Table 9. For each field it says where you can find the value in an Android app file
(APK or AAB), and what to do when the file does not show it. You need no special tool. Use it together with the
[blank templates](templates/README.md).

The field names are spelled exactly as in the CERT-In *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM*, version
2.0, dated 09.07.2025, Table 9, pages 45-48. The form in SBI RFP SBI/CC/DB/DB-Consumer/I&SP/RFP/2026-27/02, page 188, has the
same names. The notes below that form use other spellings, for example `Id:` and `Size :`. Use the names of the form.

What each field means is explained in the [guide](cert-in-cbom-android-vendors.md), section 2.

## How to use the tables

- **"Not visible in a binary: fill by hand"** means that no app file shows this value. Somebody in your company, or a
  supplier, must know it.
- **Your source code is easier to read than the app file.** But the app file also has the code of your libraries. Check both.
- **Mark values that you did not find in the file.** Write `(declared)` behind them, for example `active (declared)`.
- **Do not leave a cell empty, and do not guess.** If nobody knows the value, write `not visible in the app binary` and give
  the reason in the cover letter.

## Table 9: Algorithms

One row for each algorithm.

| Field | Where to find it in the APK or AAB | If the file does not show it |
|---|---|---|
| Name | names in calls to crypto functions in the DEX code, for example `AES/GCM/NoPadding`; algorithms of keys and certificates in the app | the app builds the name when it runs: ask the developers |
| Asset Type | always write `algorithm` | - |
| Primitive | follows from the name: block cipher, hash, signature, key agreement | - |
| Mode | the middle part of the cipher name, for example `GCM` | not a cipher: write `n/a`. A cipher name without a mode: ask the developers |
| Crypto Functions | the calls around the name: encrypt, decrypt, sign, verify, digest, key generation | ask the developers what the code does |
| Classical security level | follows from the algorithm and the key size | key size not known: ask the developers |
| OID | follows from the algorithm; in a certificate it is written directly | the algorithm has no OID: write `n/a` |
| List | the names of all algorithms that you found | add the algorithms of the code that you could not read |

**List** is one list for the whole product. Write it once, in the row `List` of the Table 8 template. In the algorithm rows,
name the part of the app that uses the algorithm, for example the app itself or a library.

## Table 9: Keys

One row for each key. **Never write the value of a private or secret key.**

| Field | Where to find it in the APK or AAB | If the file does not show it |
|---|---|---|
| Name | key files in the app; Android Keystore aliases in the code; certificate pins; the key that signed the app | choose a clear name, for example `APK signing key` |
| Asset Type | always write `key` | - |
| id | the Keystore alias in the code; for a pin, the host name | not visible in a binary: fill by hand, from your key management system |
| state | nowhere | not visible in a binary: fill by hand, for example `active`. A key made on each phone: `per device` |
| size | the key file or certificate; the key size in the code that makes the key | ask the developers. A pin is only a hash: ask the owner of the server or the CA |
| Creation Date | nowhere | not visible in a binary: fill by hand. A key made on each phone: `per device` |
| Activation Date | nowhere | not visible in a binary: fill by hand. A key made on each phone: `per device` |

## Table 9: Protocols

One row for each different TLS configuration.

| Field | Where to find it in the APK or AAB | If the file does not show it |
|---|---|---|
| Name | `TLS` for almost every app | another protocol in a library: ask its supplier |
| Asset Type | always write `protocol` | - |
| Version | TLS versions that the code sets | the app sets none: write `platform default` and the Android versions that you support |
| Cipher Suites | cipher suites that the code sets | the app sets none: write `platform default` |
| OID | nowhere: not applicable for TLS | write `n/a` |

The TLS version of a real connection also depends on your server. An app file cannot show it.

## Table 9: Certificates

One row for each certificate: the one that signed the app, certificate files in the app, and public CAs that the app pins.

| Field | Where to find it in the APK or AAB | If the file does not show it |
|---|---|---|
| Name | the common name in the certificate | choose a clear name, for example `APK signing certificate` |
| Asset Type | always write `certificate` | - |
| Subject Name | the certificate | a pinned CA: get the certificate from the CA |
| Issuer Name | the certificate | a pinned CA: get the certificate from the CA |
| Not Valid Before | the certificate | a pinned CA: get the certificate from the CA |
| Not Valid After | the certificate | a pinned CA: get the certificate from the CA |
| Signature Algorithm Reference | the certificate: name of the algorithm, best with its OID, for example `SHA256withRSA (1.2.840.113549.1.1.11)` | a pinned CA: get the certificate from the CA |
| Subject Public Key Reference | the certificate: type and size of the key, and the SHA-256 of the public key | a pinned CA: get the certificate from the CA |
| Certificate Format | write `X.509` | - |
| Certificate Extension | the ending of the file name, for example `.crt` | the signing certificate is often not a separate file: write `n/a` and the reason |

- **The app-signing certificate of Google Play is not in an AAB.** An AAB has the certificate of your upload key. Take the
  app-signing certificate from the Play Console and mark it as declared.
- **Section 5 of the [guide](cert-in-cbom-android-vendors.md)** shows how to find pins, and how to read a certificate with
  `openssl`.

## Table 8 and the SBI form

- **Table 8:** the elements and what to write are in the [guide](cert-in-cbom-android-vendors.md), section 2.
- **SBI form:** it has the same 30 fields as Table 9, so the tables above apply.
- **Output of the tool of this project:** the [field mapping of the tool](../field-mapping.md) says which text it writes into
  each field.

## Licence

This page is licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). You may share and adapt it if you credit
the author, Aditya Pise.

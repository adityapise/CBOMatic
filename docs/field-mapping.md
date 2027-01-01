# Field mapping: CERT-In Table 9, Table 8 and SBI Appendix-T

Where does each field come from, and which fields can an app file not show? The field names are spelled exactly as in the
CERT-In *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM*, version 2.0, dated 09.07.2025 (Table 8: pages 44-45,
Table 9: pages 45-48).

**How to read the column "If the app does not show it":** the text is what CBOMatic writes into the CSV cell.
**Supplement** means that you can declare the value in your [supplement file](supplement.md). A declared value is marked as
declared and never replaces a value found in the app.

| Footnote | Meaning | Can you declare it in v0.1? |
|---|---|---|
| F1 | CERT-In defines no value for this asset type | not needed |
| F2 | the scan could not read the value from the app file, for example because the app computes it when it runs | no; explain it in the cover letter if the bank asks |
| F3 | not visible in the app | **yes, in the supplement** |
| F4 | set by the Android version of the device, not by the app | no; it differs per device |
| F5 | the key is made on each device, so there is no single value | state and dates: yes, but one value for all devices is rarely true |
| F6 | the signing certificate sits in the APK Signing Block and is not a file | not needed |
| F7 | the app holds only a hash of the pinned key | no |

## Table 9: Algorithms

File `certin-algorithms.csv`. One row for each algorithm.

| Field | Source in the app | If the app does not show it |
|---|---|---|
| Name | crypto calls in DEX code, certificates, signatures | always filled |
| Asset Type | fixed: `algorithm` | always filled |
| Primitive | derived from the algorithm (`block-cipher`, `hash`, `signature`, ...) | always filled |
| Mode | the cipher string, for example `AES/GCM/NoPadding` | `n/a [F1]` |
| Crypto Functions | what the code does with it (`encrypt`, `sign`, `digest`, `keygen`, ...) | `not visible in the app binary [F2]` |
| Classical security level | derived from algorithm and key size, in bits | `not determined [F2]` |
| OID | derived from the algorithm | `n/a [F1]` |
| List | the component(s) that use the algorithm, see the note below | always filled |

**List.** CERT-In describes this field as the cryptographic algorithms that the system uses. This is one list for the
whole product, so CBOMatic writes that list into the row "List" of `certin-product.csv`. In the algorithm rows it names the
components that use the algorithm. This is CBOMatic's reading of the guideline.

## Table 9: Keys

File `certin-keys.csv`. Private and secret key values are **never** written, only their type and size.

| Field | Source in the app | If the app does not show it |
|---|---|---|
| Name | key files, hard-coded keys, Android Keystore aliases, APK signer, pins | always filled |
| Asset Type | fixed: `key` | always filled |
| id | the Keystore alias; for a pin, the host names | `not visible in the app binary [F3]` - **supplement** `id` |
| state | never in an app | `not visible in the app binary [F3]` or `per device instance [F5]` - **supplement** `state` |
| size | the key itself, or a constant in the code | `not visible in the app binary [F2]`; for a pin `unknown (only the key hash is in the app) [F7]` |
| Creation Date | never in an app | `not visible in the app binary [F3]` or `per device instance [F5]` - **supplement** `creationDate` |
| Activation Date | never in an app | `not visible in the app binary [F3]` or `per device instance [F5]` - **supplement** `activationDate` |

The extra column `[CBOMatic] Key kind` says what kind of key the row describes:

| Key kind | Meaning |
|---|---|
| `embedded` | a key in a file or string of the app |
| `hard-coded secret` | a secret key in the code: a finding, not only an entry |
| `device-generated template` | the app creates this key on each device in the Android Keystore |
| `signing key` | the public key of the APK signer |
| `upload key (not the app-signing key)` | the signer of an AAB; Google Play signs the installed app with another key |
| `pinned key (hash only)` | a certificate pin that matches no known public CA |

The last column, `[CBOMatic] Found only in library or native files`, is filled for a key that is **only stored in
library or native files** (see "Only stored in library or native files" below). Empty means: not marked. The owner is in
`findings.csv` or the report.

## Table 9: Protocols

File `certin-protocols.csv`. One row for each different TLS configuration.

| Field | Source in the app | If the app does not show it |
|---|---|---|
| Name | fixed: `TLS` | always filled |
| Asset Type | fixed: `protocol` | always filled |
| Version | TLS versions that the code sets | `platform default (Android API ...: TLS ...) [F4]`, or `runtime` when the code sets it from a run-time value |
| Cipher Suites | cipher suites that the code sets | `platform default [F4]`, or `runtime` |
| OID | none: CERT-In defines no OID for TLS | `n/a [F1]` |

Most apps let Android choose the TLS version. Then the app file can only show the range for the supported Android versions.
Your server decides too; the server is not part of this CBOM.

## Table 9: Certificates

File `certin-certificates.csv`. The APK signer, certificate files, and public CAs that the app pins.

| Field | Source in the app | If the app does not show it |
|---|---|---|
| Name | the common name; `apk-signer:...` for an APK signer, `apk-upload-signer:...` for an AAB signer | always filled |
| Asset Type | fixed: `certificate` | always filled |
| Subject Name | the certificate | empty |
| Issuer Name | the certificate | empty |
| Not Valid Before | the certificate | empty |
| Not Valid After | the certificate | empty |
| Signature Algorithm Reference | the certificate: name and OID | empty, for example for a pinned CA |
| Subject Public Key Reference | the certificate: key type, size and SHA-256 of the public key | empty |
| Certificate Format | fixed: `X.509` | always filled |
| Certificate Extension | the file extension, for example `der` | `n/a (embedded in APK Signing Block) [F6]` or `n/a (pinned by key hash; certificate not in the app) [F7]` |

**Certificate Extension** means the *file* extension here. The X.509 extensions of a certificate are in `cbom.cdx.json`.

**Pinned public CAs.** An app holds only the hash of a pinned key. If the hash belongs to a known public CA, CBOMatic takes
the data of the certificate from its built-in list of CA certificates (Common CA Database).

The last column, `[CBOMatic] Found only in library or native files`, is filled for a certificate that is only stored in
library or native files. Empty means: not marked. The owner is in `findings.csv` or the report.

## Only stored in library or native files

A key or certificate gets this mark when every place where it was found is a setting or file in library or native files.
The mark says where it is, not whose code it is. A native file can be the vendor's own code. It gets no mark when any
place is outside them, in compiled app code (for example `libapp.so` or `libil2cpp.so`), or in code whose owner is not
known or only guessed. It gets no mark at all when the scan is partial or findings were dropped. In a library file (AAR or
JAR), the library's own code and native files do not count.

**The scan does not show whether the app uses it.** The mark removes no finding and changes no severity.

| Where | What you see |
|---|---|
| `certin-keys.csv`, `certin-certificates.csv`, the same tables in `submission.html` and the workbook | `[CBOMatic] Found only in library or native files` with the names of the owners |
| `findings.csv`, the report, `[CBOMatic] Usage` | `CONTAINED` instead of `CONFIG` |
| `cbom.cdx.json` | `cbomatic:usage` stays `CONFIG`; this property is the mark: `cbomatic:storedOnlyInLibraryOrNativeFiles=true` |
| `certin-product.csv`, Appendix-T, RBI Annex V | for example "Certificates: 24, of which 23 only stored in library or native files" |
| RBI Annex III, usage context | "only stored in library or native files", with the owners |

A marked **private key** keeps its finding. Treat it as exposed until whoever wrote that code, possibly you, confirms it
is a public test key.

## Table 8: Product

File `certin-product.csv`. The options win over the supplement.

| Element | Source | If the app does not show it |
|---|---|---|
| Model Name | app name; for an SDK `--subject-name` | **supplement** `product.name` |
| Version | `versionName (versionCode)`; for an SDK `--subject-version` | **supplement** `product.version` |
| Vendor & Origin Information | not in an app | `--supplier` and `--origin`, or **supplement** `product.supplier`, `product.origin` |
| License Information | not in an app | `--license`, or **supplement** `product.license` |
| Cryptographic Asset | number of assets in each group | always filled |
| Communication Protocol | the protocol rows | always filled |
| Hardware | fixed: not applicable for software | always filled |
| Software Dependencies | libraries that CBOMatic recognised; **not a complete SBOM** | attach your SBOM |
| Environmental Impact | fixed: not applicable for software | always filled |
| Vulnerabilities | not assessed by CBOMatic | attach your SBOM or VEX |
| Attestations | fixed: "See signed cover letter" | sign the [cover letter](cover-letter-template.md) |

Extra rows give the package name, the version, the SHA-256 of the scanned file and of the signer certificate, and the
artefact role. The app-signing certificate of an app on Google Play is not in an AAB: use `--app-signing-cert-sha256` or the
**supplement** field `product.appSigningCertSha256`.

## A library file (AAR or JAR)

The files and column headers are the same. These values differ:

| Element | Value |
|---|---|
| Model Name, Version | the library's, with the source; without a version: "Vendor to declare" |
| Package name | the package name of an AAR's manifest; "n/a (library)" for a JAR |
| versionCode, signer and app-signing certificate | "n/a (library)" |
| Footnote F2 | "Not determined: the scan could not read this value from the library file" |
| Software Dependencies | what the file bundles; libraries it needs but does not contain are not checked |
| Attestations | "Vendor to declare" |
| Platform default (TLS versions, bare `AES`) | "depends on the device and on the app that uses this library" |
| Owner (Table 9 "List") | the library, or the part that it bundles |
| PSB component type | "Library (SDK)" |
| RBI scope | "This library file only"; "Not visible in a library file" |

In the CBOM, `group` and `purl` (`pkg:maven/...`) are written only when group, name and version all come from the file's
`pom.properties` and most classes sit under that group. A name or version from your options or your supplement gives none.

## RSA today, and what is to check

The official columns do not say what RSA means today. Below `certin-algorithms.csv`, below `sbi-appendix-t.csv`, on the
same sheets of the workbook and in answer 4 of RBI Annex V there is one sentence with the number of
RSA entries that are weak today, to check, not determined or fine today. In `submission.html` this sentence is at the top,
and below the algorithm table a small table gives the value per entry, with the reason for `WEAK TODAY`. A second sentence names the entries with
`CHECK-RSA-SIZE` (more than one possible key size) or `CHECK-RSA-RAW` (an RSA call that adds no padding itself): they are
not proven weak and not proven safe. See [reading results](reading-results.md).

When a private RSA key, or a private key of unknown type, is inside the file, the sentence starts with their number.
The rows of these keys say to replace them now: in the "Key kind" column of `certin-keys.csv` and the Keys table of
`submission.html`, in "RSA today" of `findings.csv`, and in the key management cell of RBI Annex III, which also has the
number in a row above its table. The RSA entry of the size of a shipped RSA key is marked in `findings.csv`, in the
table of `submission.html` and in Annex III.

## SBI Appendix-T

File `sbi-appendix-t.csv`, in the layout of RFP SBI/CC/DB/DB-Consumer/I&SP/RFP/2026-27/02, page 188. Groups 1 to 4 are the
four Table 9 groups with the same field names, so the tables above apply.

- By default each field has a short summary and points to the full table in `submission.html`. `--appendix-t per-asset`
  repeats the form for every item.
- The numbers `1.1`, `1.2`, ... are added by CBOMatic. The SBI form numbers only the groups.
- Group 5, "Inventory information", is added by CBOMatic too: coverage, artefact role, SHA-256, author, tool version. Set the
  author with `--author` or the **supplement** field `product.author`.

## RBI committee report, Annex III and V (`--format rbi`)

The layout is based on the report of the RBI expert committee on quantum-secure finance (Q-SAFE). These are
recommendations: the files are drafts, not an RBI form.

| Cell text | Meaning |
|---|---|
| a value | seen by the scan, or marked `(declared)` when you gave it |
| Vendor to confirm | you must fill this in |
| Not determined by the scan; vendor to confirm | the app uses something here, or the scan found nothing, and the value could not be read |
| Bank to complete | only the bank knows this |
| Not visible in an app | no app file can show this |

- **CBOM Reference ID** is the `serialNumber` of the `cbom.cdx.json` written in the same run.
- **PQC seen:** "by the app" means the app's own code, configuration or signature. PQC that is only contained in bundled or
  unattributed code is listed apart, because use by the app was not seen.
- **Quantum status:** the report also has "quantum-weakened". CBOMatic does not use it and lists AES of every key size as
  quantum-resistant.
- **Annex V** has 18 questions, numbered 1-8 and 10-19 as in the report. Questions 1-5 and 16 get evidence from the scan. No
  question is answered for you. The contract clauses of Annex V are not included.

## What no app file can show

These things are outside a CBOM made from an app. If the bank asks for them, answer separately:

- keys and certificates on your servers and in HSMs
- key rotation, key custody and backup procedures
- the TLS settings of your servers
- crypto in code that the app downloads later

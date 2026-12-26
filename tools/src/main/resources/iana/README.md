# Vendored IANA TLS Cipher Suites registry

Byte-identical copy, input of `:tools:generateIana` (DESIGN A.13). Do not edit; replace the file and regenerate instead.

Source: https://www.iana.org/assignments/tls-parameters/tls-parameters-4.csv. Downloaded 19 Dec 2026.
Licence: IANA Protocol Registries are dedicated to the public domain under CC0 1.0
(Joint Statement of IANA and IETF, https://www.iana.org/help/licensing-terms, revised 2021-11-10).

| File | Bytes | Lines | SHA-256 |
|---|---|---|---|
| `tls-parameters-4.csv` | 30 018 | 455 | `949ed87e901bb77314a96ad5a7b78c0b4b38ec56d16425efa2057a2efbd1570f` |

Regenerate: `./gradlew :tools:generateIana` writes `analyzers/src/main/resources/cbomatic/iana/tls-cipher-suites.csv`,
whose first line repeats the SHA-256 above.

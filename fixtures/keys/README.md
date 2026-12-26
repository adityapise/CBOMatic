# Test-only signing keys (DESIGN A.11)

**These keys are for test fixtures only. They protect nothing. Never sign a real app with them.**
The password is public on purpose: `zoo-test-only` (store and key).

| File | Alias | Subject | Key | Validity | Signs |
|---|---|---|---|---|---|
| `zoo-debug.p12` | `zoo-debug` | `CN=Android Debug, O=Android, C=US` | RSA 2048, SHA256withRSA | 2026-01-01 + 30 years | `*-debug.apk` |
| `zoo-release.p12` | `zoo-release` | `CN=droidcbom zoo release test key` | RSA 3072, SHA256withRSA | 2026-01-01 + 30 years | `*-r8.apk`, `*.aab`, demo bank |

RSA (not EC) keys: PKCS#1 v1.5 signatures are deterministic, so a rebuild with the same inputs gives the same bytes.
Made once with `keytool -genkeypair -storetype PKCS12 …` (JDK 21) and checked in; `regenerate.sh` never recreates them.

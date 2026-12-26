# Shared zoo resources (cases 050 and 052)

Added to `zoo-java` and `zoo-kotlin` by `zoo-app.gradle.kts`.

| File | Case | What |
|---|---|---|
| `res/xml/network_security_config.xml` | 050 | one SHA-256 pin `u7n6fnBRmWnpSf9YC+tZ5xSTmcvw6W6VqUxkdenTesQ=` (SHA-256 of the text `droidcbom zoo case 050 nsc pin`; no real key), expiration 2027-05-01, `overridePins="true"` for user CAs, cleartext for `legacy.zoo.example` |
| `assets/certs/ca.pem` | 052 | self-signed test CA, EC P-384 / SHA384withECDSA, `CN=droidcbom zoo expired test CA, O=droidcbom test`, valid 2018-12-31T18:30Z .. 2020-01-01T18:30Z (expired), SHA-256 `40de0dde954dfbd31cd087053bd3ebadf0e26b257b026029579ebcbe8d426438`. Private key discarded. |
| `res/raw/pub.der` | 052 | RSA 4096 SubjectPublicKeyInfo (DER), SHA-256 `10c1905064069fc3c6f6191035086941e61120eaa3ce83090dcba58072a4dfa1`. Private key discarded. |

Made once with keytool (JDK 21) and OpenSSL 3 and checked in; never regenerated.

# Cross-check of RSA results

Two sources that share no code with the scanner:

- a **second reader** of `dexdump` text (`rsa_sites.py`);
- a **device log** of what Android really does (`rsa-truth/`: the cases in `Truth.java`, the spies in `Spy.java`).

Neither gives a verdict. They show where to look.

## Run

Needs Python 3, a JDK and the Android SDK (`ANDROID_HOME`): build-tools and `platforms/android-34`.

```
python -I test_crosscheck.py
python -I rsa_sites.py app.apk -o sites.json
cbomatic scan -o out --reproducible --as-of=2026-12-30 app.apk
python -I compare.py sites.json out/submission/cbom.cdx.json

# Device log. Start an API 34 emulator first; only an emulator serial is accepted.
emulator -avd <api34 avd> -port 5584 -no-window -read-only -no-snapshot
python -I rsa-truth/run.py build-folder emulator-5584      # writes truth.apk and device.log
```

Scan `build-folder/truth.apk` and compare it the same way.

## What it cannot see

Second reader:

- A name or size counts only when every path to the call gives the same constant in the same method. Fields, parameters,
  joined strings and names picked in branches are unknown.
- Only `getInstance`, the RSA key specs, `initialize`, `Cipher.init`, `initSign` and `initVerify` of the Java API.
  No Keystore builder paddings, no strings, keys, certificates or files, no native code, no other library's own API.
- Only `classes*.dex` of one APK.

Device log:

- Only the test cases, not real apps. `app_process` has no AndroidKeyStore: cases A10 to A12 are skipped.
- One Android version (API 34). The provider at place 1 sees requests by name, not ones that name another provider.

## Results, 30 Dec 2026

CBOMatic 0.1.2 (published Windows package, rule pack 2026.12.1), API 34 x86_64 emulator. Two runs gave the same output.

Updated 31 Dec 2026 for F02l (D1 fixed): rows C01, C02, C03 and C05 come from JVM tests of the same code (`RsaProofTest`), not
from a new scan of `truth.apk`; the table of the ten apps comes from a new scan and `compare.py`.

### Test cases

Android accepts a provider at place 1 under `app_process`. **Without `initialize`, Android made a 2048-bit RSA key**
(provider AndroidOpenSSL).

30 cases: A 12, B 10, C 5, D 2, E 1. The scan column says what the scan reports **at that place**; several places can share
one asset, and a rule names only some of them. "-" means nothing reported. "?" means unknown. `QV-RSA` (quantum) is on
every RSA asset and is not repeated.

The spies are in their own package. In the same package as the cases, the scanner takes the cases for part of a crypto
library (the package holds a `Provider`) and hides calls whose name is not known.

| Case | Scan | Second reader | Device | Difference |
|---|---|---|---|---|
| A01 initialize(1024) | RSA-1024, weak | 1024 | made 1024 | none |
| A02 1024, then 4096 in a branch | 1024 or 4096, check | 1024,4096 | 1024 and 4096 | none |
| A03 2048, then 1024 in a branch | 1024 or 2048, check | 2048,1024 | 2048 and 1024 | none |
| A04 1024, then always 3072 | 1024 or 3072, check | 1024,3072 | only 3072 | known limit: every size is kept, also an overwritten one |
| A05 size from `b ? 1024 : 2048` | 1024 or 2048, check | ? | 1024 and 2048 | second reader limit |
| A06 size from a parameter | size not determined | ? | 1024 | known limit: no flow between methods |
| A07 no initialize | size not determined | no size | 2048 | known limit: no default size is assumed |
| A08 initialized, never used | RSA-1024, weak | 1024 | no key made | known limit: the setting counts as use |
| A09 generator in a field | size not determined | no size | 1024 | known limit: no flow between methods |
| A10 Keystore, no size | RSA-2048 | ? | skipped | not checked on the device |
| A11 Keystore, 1024 | RSA-1024, weak | 1024 | skipped | not checked on the device |
| A12 old Keystore, 1024 | RSA-1024, weak | 1024 | skipped | not checked on the device |
| B01 PKCS1 decrypt | PKCS1 v1.5, no weak rule here | decrypt | mode 2, private | none |
| B02 PKCS1 encrypt | PKCS1 v1.5, weak | encrypt | mode 1, public | none |
| B03 encrypt mode with a private key | PKCS1 v1.5, no weak rule here (a signature) | encrypt | mode 1, private | second reader limit: does not look at the key |
| B04 mode from a parameter | PKCS1 v1.5, use not known | mode ? | mode 1, public | known limit of both: no flow between methods |
| B05 init in another method | PKCS1 v1.5 where created, use not known | where created | init in the caller | known limit of both |
| B06 NoPadding, decrypt, public key | raw RSA, no check rule here | decrypt | mode 2, public | none |
| B07 NoPadding, encrypt | raw RSA, check | encrypt | mode 1, public | none |
| B08 bare "RSA" | raw RSA, check | encrypt | mode 1, public | padding not logged |
| B09 OAEP | OAEP, size not determined | encrypt | mode 1, key 2048 | known limit: key comes from the caller |
| B10 SHA256withRSA verify | size not determined | verify | requested | known limit: key comes from the caller |
| C01 RSAPublicKeySpec, constant modulus | 1024, weak | spec, no size | KeyFactory requested | second reader limit |
| C02 SPKI bytes | 1024, weak, and the public key | no size | KeyFactory requested | second reader limit |
| C03 SPKI bytes, then OAEP | OAEP 1024, weak; key 1024, weak, and the public key | encrypt | key 1024 | none |
| C04 KeyFactory, unknown spec | RSA, no size | RSA | KeyFactory requested | none |
| C05 RSAPublicKeySpec, factory name from the caller | RSA, size not determined, at the spec; `runtime`, info, at the factory | RSAPublicKeySpec | KeyFactory RSA | none (was defect D1) |
| D01 RSA only in text | - | - | no request | none |
| D02 private method never called | RSA-512, weak | 512 | not run | known limit: reachability is not analysed |
| E01 "RS256" text only | - | - | no request | none |

### Ten public apps (`corpus/fdroid.csv`)

Methods with RSA in code. RSA in files, signatures and certificates is not compared.

| App | Both | Only ours | Only second reader |
|---|---|---|---|
| aegis | 0 | 0 | 0 |
| antennapod | 0 | 2 | 2 |
| briar | 1 | 3 | 0 |
| conversations | 0 | 1 | 2 |
| element | 4 | 2 | 0 |
| fluffychat | 3 | 1 | 0 |
| k9mail | 2 | 0 | 0 |
| keepassdx | 3 | 1 | 3 |
| openkeychain | 3 | 0 | 1 |
| tusky | 0 | 1 | 2 |
| Total | 16 | 11 | 10 |

Only ours, all limits of the second reader:

| App and method | Why |
|---|---|
| fluffychat `ua0.g0` | RSA from the Keystore builder's OAEP padding; builders' paddings are not read |
| tusky, antennapod, conversations `CryptoUpcalls.rsaOpWithPrivateKey` (3) | name is "RSA/ECB/" joined with a padding picked in branches |
| keepassdx `Signature.sign` | name picked in branches (ECDSA or RSA) |
| element `SecretStoringUtils.getEncryptCipher` | name picked in a branch (AES or RSA) |
| element `DbxOfficialAppConnector.<clinit>` | certificates stored as constants |
| antennapod `BackportTrustManager.create` | certificates stored as text |
| briar `ScreenFilterMonitorImpl` field and `isPlayServices` (2) | public key stored as text |
| briar `FDroidSignaturePin.<init>` | certificate stored as text |

Only the second reader, each one an RSA key spec or key generation spec. The two `CompositeIndex` rows hold constant sizes
from 2048 to 4096; the values of the others are known only at run time.

| App and method | Result |
|---|---|
| tusky, antennapod, conversations Conscrypt `OpenSSLRSAKeyFactory` (6) | known limit: a provider converting a key it was given |
| keepassdx, openkeychain Bouncy Castle `rsa.KeyFactorySpi.engineGetKeySpec` (2) | known limit: the same |
| keepassdx Bouncy Castle composite `CompositeIndex.<clinit>` (2) | known limit: a table of key specs, nothing is generated |

**D1, fixed by F02l.** `new RSAPublicKeySpec(...)` or `new RSAPrivate(Crt)KeySpec(...)` with values from run time gave no RSA
finding when the scanner did not see the `KeyFactory` name, although the class name says RSA (test case C05, minidns in
k9mail, OpenPGP keys in openkeychain, a Bouncy Castle converter in keepassdx). Now the spec is listed as RSA, size not
determined, unless a `KeyFactory` of the same method already says RSA without a size. EC key specs do the same with EC.

Limit: no such row inside a provider's own converter (the class extends `KeyFactorySpi`, or its superclass chain leaves the
DEX file and the method looks like a `KeyFactorySpi` method). Constant sizes and shipped private keys are still reported there.

Limit: a factory with one proven key size shows that size. If the app passes the factory on through a field, a return value or
a container such as a map, other uses of it are not seen, so another size can be missing at that place.

On 30 Dec, 130 methods of the ten apps had a call with a name unknown to the second reader and no RSA finding of ours. Some had a
`runtime` row of ours. They were not checked one by one: they may be any algorithm.

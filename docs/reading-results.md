# Reading your results

Read in this order: `READ-ME-FIRST.txt`, then `internal/report.html`, then the files in `submission/`.

## 1. Coverage: how much could the tool read?

Look at this first. It tells you how far you can trust an empty or short list.

| Level | Meaning | What to do |
|---|---|---|
| `FULL` | The tool read practically all the app's DEX code and saw no sign of hidden code | Use the results |
| `REDUCED` | A part was not read, or something makes the reading less reliable: a protector, encrypted strings, much reflection, the app can load more code while it runs (ask the vendor what is loaded), missing split APKs | The list is a lower bound. Read "Coverage" in the report. Can you scan a better file? See [which-file.md](which-file.md) |
| `MINIMAL` | Most of the code was not read, or important classes are missing from the file | Do not use the list alone. Scan the build before protection. For Flutter, React Native and .NET apps this level is expected. React Native code is never `FULL`: see below |

- The **share of code bytes** next to the level is the part of the app's code that was analysed.
- The **signals** below the level say why it was lowered.
- `DYNAMIC-LOAD`: the app can load more code while it runs. Such code may be missing from the list. The text names the
  class loaders and methods found. `DYNAMIC-LOAD-LIBRARY` is a note only: the loader is in a known library.
- Google Play services loads Google's modules from the phone. CBOMatic knows only its package
  `com.google.android.gms.dynamite`: there, `PathClassLoader`, `DelegateLastClassLoader` and `BaseDexClassLoader` are
  normally only a note. The level is still REDUCED if the build renamed the classes. With several DEX files, a loader
  call in a helper class is a note only when every DEX file was read and every caller found is in a known library.
  Otherwise ask your developers whether the named class belongs to Google Play services.
  The package name alone decides; it is no proof that the code is Google's.
- `DEX-OTHER-NAME`: a file with another name starts like a DEX file (Android code). It was not read, so the level is at
  most REDUCED and its bytes count as code not analysed. The scan does not know whether the app ever loads it.
- `DEX-IN-ARCHIVE`: a packed (ZIP) file inside the app lists `.dex` files. Only its list of names was read. Same effect
  as `DEX-OTHER-NAME`.
- `CLASSES-IN-ARCHIVE` (note only): a packed file holds Java class files and no `.dex` file. They were not read. Android
  cannot run class files as they are.
- `ARCHIVE-NOT-LISTED`: a file that starts like a ZIP could not be opened in full to see its names, because it is damaged or
  over a limit. The level is at most REDUCED.
- A ZIP inside a packed file, or a ZIP behind other leading bytes, is not checked.
- `ELF-OTHER-NAME` (note only): a file whose name does not end in `.so` is a native program or library (ELF). It was not
  read.
- `JS-OTHER-FOLDER` (note only): JavaScript files outside the usual folders were searched for libraries, keys and pins,
  as the bundle is. Their code is not analysed.
- **FULL does not mean "everything was found".** Values that the app makes at run time, reflection and other blind spots
  remain. The [validation report](validation/v0.1.md) lists them, and for
  React Native [this page](validation/v0.2-react-native.md).
- The level is on every output and in every CSV row, so nobody can read the list without it.
- An empty group says "found in analysed code", never just "none".

### Flutter, React Native and .NET

The main code of these apps is Dart, JavaScript or .NET code, not DEX. CBOMatic does not analyse it, apart from the React
Native calls described below. The result is normally
MINIMAL with exit code 5, and **this is expected**. The CBOM still shows what the DEX code, native strings, network
security config, signing and files show. Tell the bank in the cover letter which part was not analysed.

### React Native

Of the JavaScript code, only calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode are
analysed. All other JavaScript is not analysed. So the list is a lower bound, and a React Native app is never `FULL`:
it is `REDUCED`, or `MINIMAL` when the JavaScript bundle is larger than the DEX code. The bundle counts in the total
code bytes, but never as analysed, even if calls in it were found.

**A known build** is a file of one of these versions, exactly as the React Native 0.76.9 preset writes it, compiled by
one of our three pinned compilers to Hermes bytecode 96, 98 or 99:

| Library | Known versions |
|---|---|
| crypto-js | 3.3.0, 4.1.1, 4.2.0 |
| node-forge | 1.3.1, 1.3.3, 1.4.0, 1.4.2, 1.4.3, 1.4.4, 1.4.5, 1.5.0, 1.6.0 |
| jsencrypt | 3.2.1, 3.3.2, 3.5.4 |

**A note** (`HERMES-NOT-FOLLOWED`) says that calls are missing from the list, and why:

- the library is in the bundle, but this build of it is not a known one (another version, preset or compiler), so its
  calls can be missing from the list;
- some uses could not be followed, for example a library kept in an object, a name that is known only when the app runs,
  or a part of an object before a spread;
- following the calls takes more work than the limit allows.

The other `HERMES-` notes say that a bundle could not be read, or only in part, or does not match its own checksum.

**What is not seen:**

- other React Native presets, Babel or compiler versions, and other versions of the three libraries;
- all other JavaScript libraries (they are named by their strings only, if at all);
- React Native's own crypto modules as seen from JavaScript;
- plain JavaScript bundles (not Hermes bytecode);
- bare calls such as `pbkdf2(p, s)` (a bare hash or HMAC of crypto-js is reported); SHA3, RabbitLegacy and EvpKDF of
  crypto-js; the hashes of node-forge;
- keys and options held in variables of a module;
- code that arrives as an over-the-air update;
- iOS apps.

**Finding a place.** A finding in a bundle gives the function's name and number, for example `lockCard (function 412)`,
or only `function 412` if the function has no name, and an offset. Release bytecode has no line numbers: search your
JavaScript source for the name. The offset is the byte position of the call in the bundle file.

## 2. Status: what kind of item is it?

| Status | Meaning | Examples |
|---|---|---|
| `WEAK_NOW` | Weak or disallowed today, without any quantum computer | DES, 3DES encryption, RC4, RSA below 2048 bits, AES in ECB mode, a TrustManager that accepts everything |
| `ACTION_REQUIRED` | Not proven weak, but something must be checked or has a date | RSA that could be weak (`CHECK-RSA-SIZE`, `CHECK-RSA-RAW`), a pinned public P-256 CA, a pin without a backup, pins that expire soon |
| `QUANTUM_VULNERABLE` | Not reported as weak today; a large quantum computer would break it. For RSA, read the column "RSA today". | RSA, ECDSA, ECDH, X25519, TLS with no post-quantum group set in the file |
| `LEGACY` | Acceptable for now; check the use and plan its end | SHA-1 or MD5 outside signatures |
| `UNKNOWN` | The tool could not classify it | unknown algorithm names, pins that match no known CA |
| `HYBRID` | Classical and post-quantum combined, set in code | X25519MLKEM768 set in the app |
| `PQC` | PQC algorithm (NIST FIPS 203/204/205). Keep crypto-agile. | ML-KEM, ML-DSA, SLH-DSA |
| `QUANTUM_RESISTANT` | No quantum action needed | AES, SHA-256, HMAC-SHA-256 |

An item has one status: the most urgent one, in the order of this table.

**Almost every app has many `QUANTUM_VULNERABLE` items.** RSA and elliptic curves are in TLS, in signatures and in APK
signing. This is normal today. It is input for a migration plan, not a reason to stop a release.

TLS on the platform stack stays `QUANTUM_VULNERABLE`, although Google plans X25519MLKEM768 as the preferred group of
Android's own TLS on supported devices with Android 12 or later. The app file does not show which device runs the app or
which server it talks to, and both must support the group before it is used.

### RSA today

`findings.csv`, the reports and the CBOM (`cbomatic:rsaToday`) say what each RSA entry means today. `submission.html` has
its own small table for it. The first line that fits wins:

| RSA today | Meaning |
|---|---|
| `WEAK TODAY` | a weak-RSA rule hit: a key below 2048 bits, PKCS#1 v1.5 encryption, data encrypted without padding, or a weak digest in the signature |
| `WEAK KEY, ONLY STORED IN BUNDLED CODE` | a key below 2048 bits that lies only inside bundled code; the scan does not show whether the app uses it |
| `CHECK: could be weak` | somebody has to look at the place |
| `NOT DETERMINED: use` | the scan could not see whether a PKCS#1 v1.5 cipher encrypts, which would be weak; check this first, then the key size if the report says it could not be read |
| `NOT DETERMINED: key size` | the scan could not read the key size; confirm that it is at least 2048 bits |
| `FINE TODAY, quantum-vulnerable` | every size the code can set is 2048 bits or more, and nothing above applies |

'Fine today' means RSA of 2048 bits or more where no rule found a weak padding or hash in use. A key size alone does
not show the padding. A certificate's own SHA-1 or MD5 self-signature does not count: nothing relies on it. Such RSA
needs a migration plan, not an urgent fix. A finding about the APK file itself (`FIND-JANUS-POLYGLOT`,
`SIGN-V32-STRIPPED`) keeps the status of the entry and does not change this value.

Other algorithms show `n/a`, and a row of an RSA key shows `see the algorithm row`. In
`findings.csv` the row of a check says "to check" even when another place of the same entry is weak.

A private key inside the file changes this. Anyone with the file can copy it, so it does not wait for a migration plan:

- The row of a shipped private RSA key shows `PRIVATE KEY IN THE FILE: replace it now`. A private key whose type the
  scan cannot read, such as an encrypted PKCS#8 key, shows `PRIVATE KEY IN THE FILE, may be RSA: replace it now`.
- The RSA entry of the size of such an RSA key adds `a private key of this size is in the file, see the row of the key`.
- The RSA sentence starts with the number of these keys ("at least", because keys that cannot be told apart are counted
  once), and says that RSA marked fine today needs a migration plan, not an urgent fix, unless its private key is in
  the file.

The two check rules:

- `CHECK-RSA-SIZE`: the code can use more than one key size and at least one is below 2048 bits, or one size is below
  2048 bits and another could not be read. Remove every size below 2048 bits.
- `CHECK-RSA-RAW`: an RSA call adds no padding itself. That is safe only if the code pads the data first (or, when it
  decrypts, checks and removes the padding), as some signature libraries do.

## 3. Quantum status: a second, separate answer

An item can be weak now *and* vulnerable to quantum computers. So each item also has a **quantum status**:
`QUANTUM_VULNERABLE`, `QUANTUM_RESISTANT`, `PQC`, `HYBRID` or `UNKNOWN`. When it differs from the status, both are shown:

- `RSA-1024 (WEAK_NOW; QUANTUM_VULNERABLE)`: replace it now, and not with a longer RSA key only.
- `AES-ECB (WEAK_NOW; QUANTUM_RESISTANT)`: the mode is the problem, not the algorithm.

Banks often ask for the number of quantum-vulnerable items. Take it from the quantum status table in the report or from
`counts.byQuantumStatus` in `summary.json`.

## 4. Severity and who has to act

Severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) belongs to a finding of one rule, not to an item. `--fail-on` uses
the severity.

| Group in the report | Action owner | What it means for you |
|---|---|---|
| Fix before release | `vendor-now` (CRITICAL or HIGH) | Your code. Fix it before you submit |
| Plan (dated) | `vendor-now` (lower severity), `vendor-plan` | Your code. Put it in your plan with a date |
| Depends on Android/Play or a library owner | `platform`, `library-owner` | You cannot change it yourself. Ask the library owner, or track it |
| Information | `none` | Nothing to do |

`cbomatic policy show <RULE-ID>` prints a rule with its sources.

### Dated deadlines

The report's table "Dated deadlines" lists, for the rules that hit, what the dates are for. These NIST dates bind US
federal systems; for others they are a reference. They are for new signatures, new keys and newly protected data.
Deprecated means still allowed, with some risk. NIST still allows checking old signatures, recovering old keys and
reading old data (legacy use). "After 2027" means from 1 January 2028. The dates do not change a rating.

## 5. Is it used, or only there?

| Usage | Meaning | In the CERT-In tables? |
|---|---|---|
| `CALLED` | Code in the app calls it | yes |
| `CONFIG` | A configuration sets it, for example the network security config | yes |
| `CONTAINED` | A key or certificate that is only stored in library or native files; the scan does not show whether the app uses it. A native file can be the vendor's own code | yes, with `[CBOMatic] Found only in library or native files` |
| `CAPABILITY` | A library in the app could do it; no sign that the app uses it | no; only under "Library capabilities" in the report |

Example: a native library that knows ML-KEM does **not** mean that the app uses post-quantum TLS.

The **owner** says whose code it is: `APP`, `SDK_UNDER_ANALYSIS`, `LIBRARY`, `PROTECTOR`, `DYNAMIC_LOAD_CANDIDATE` (code
that may be loaded later), or `UNATTRIBUTED` (often renamed by R8, so the tool cannot tell).

The **confidence** (`HIGH`, `MEDIUM`, `LOW`) says how sure the evidence is. Check `LOW` items by hand.

## Results of a library (AAR or JAR)

- The list covers the library file only. The app that uses it needs its own CBOM.
- "Depends on the device and on the app that uses this library" marks a default that the library does not set: TLS
  versions and cipher suites, or the mode of a bare `AES`.
- "n/a (library)" marks what a library does not have: version code, signing certificates and, for a JAR, a package name.
  An AAR shows the package name of its manifest.
- "Not determined [F2]" means that the scan could not read the value from the file. The library file may
  still hold it.
- "Version text in the code" is a version string found inside a known library. It is not a declared version: confirm it.
- Classes are read without R8 and without the app. Maven dependencies are not included unless the file bundles them.

## 6. If you think a finding is wrong

1. Look at the evidence: file, class and offset. With R8, use your `mapping.txt` to find the real class name.
2. Check whether the code belongs to a library.
3. v0.1 cannot suppress a finding. Explain it in the cover letter.
4. Please [tell us](../../../issues), with a few lines of code and never with the app.

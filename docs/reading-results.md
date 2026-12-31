# Reading your results

Read in this order: `READ-ME-FIRST.txt`, then `internal/report.html`, then the files in `submission/`.

## 1. Coverage: how much could the tool read?

Look at this first. It tells you how far you can trust an empty or short list.

| Level | Meaning | What to do |
|---|---|---|
| `FULL` | The tool read practically all the app's DEX code and saw no sign of hidden code | Use the results |
| `REDUCED` | A part was not read, or something makes the reading less reliable: a protector, encrypted strings, much reflection, code loaded later, missing split APKs | The list is a lower bound. Read "Coverage" in the report. Can you scan a better file? See [which-file.md](which-file.md) |
| `MINIMAL` | Most of the code was not read, or important classes are missing from the file | Do not use the list alone. Scan the build before protection. For Flutter, React Native and .NET apps this level is expected |

- The **share of code bytes** next to the level is the part of the app's code that was analysed.
- The **signals** below the level say why it was lowered.
- **FULL does not mean "everything was found".** Values that the app makes at run time, reflection and other blind spots
  remain. The [validation report](validation/v0.1.md) lists them.
- The level is on every output and in every CSV row, so nobody can read the list without it.
- An empty group says "found in analysed code", never just "none".

### Flutter, React Native and .NET

The main code of these apps is Dart, JavaScript or .NET code, not DEX. v0.1 does not analyse it. The result is normally
MINIMAL with exit code 5, and **this is expected**. The CBOM still shows what the DEX code, native strings, network
security config, signing and files show. Tell the bank in the cover letter which part was not analysed.

## 2. Status: what kind of item is it?

| Status | Meaning | Examples |
|---|---|---|
| `WEAK_NOW` | Weak or disallowed today, without any quantum computer | DES, 3DES encryption, RC4, RSA below 2048 bits, AES in ECB mode, a TrustManager that accepts everything |
| `ACTION_REQUIRED` | Not proven weak, but something must be checked or has a date | RSA that could be weak (`CHECK-RSA-SIZE`, `CHECK-RSA-RAW`), a pinned public P-256 CA, a pin without a backup, pins that expire soon |
| `QUANTUM_VULNERABLE` | Not reported as weak today; a large quantum computer would break it. For RSA, read the column "RSA today". | RSA, ECDSA, ECDH, X25519, classical TLS key exchange |
| `LEGACY` | Acceptable for now; check the use and plan its end | SHA-1 or MD5 outside signatures |
| `UNKNOWN` | The tool could not classify it | unknown algorithm names, pins that match no known CA |
| `HYBRID` | Classical and post-quantum combined, and in use | X25519MLKEM768 set in the app |
| `PQC` | PQC algorithm (NIST FIPS 203/204/205). Keep crypto-agile. | ML-KEM, ML-DSA, SLH-DSA |
| `QUANTUM_RESISTANT` | No quantum action needed | AES, SHA-256, HMAC-SHA-256 |

An item has one status: the most urgent one, in the order of this table.

**Almost every app has many `QUANTUM_VULNERABLE` items.** RSA and elliptic curves are in TLS, in signatures and in APK
signing. This is normal today. It is input for a migration plan, not a reason to stop a release.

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

## 6. If you think a finding is wrong

1. Look at the evidence: file, class and offset. With R8, use your `mapping.txt` to find the real class name.
2. Check whether the code belongs to a library.
3. v0.1 cannot suppress a finding. Explain it in the cover letter.
4. Please [tell us](../../../issues), with a few lines of code and never with the app.

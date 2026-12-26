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
| `ACTION_REQUIRED` | Not weak, but there is a date or an operational risk | a pinned public P-256 CA, a pin without a backup, pins that expire soon |
| `QUANTUM_VULNERABLE` | Fine today; a large quantum computer would break it | RSA, ECDSA, ECDH, X25519, classical TLS key exchange |
| `LEGACY` | Acceptable for now; check the use and plan its end | SHA-1 or MD5 outside signatures |
| `UNKNOWN` | The tool could not classify it | unknown algorithm names, pins that match no known CA |
| `HYBRID` | Classical and post-quantum combined, and in use | X25519MLKEM768 set in the app |
| `PQC` | PQC algorithm (NIST FIPS 203/204/205). Keep crypto-agile. | ML-KEM, ML-DSA, SLH-DSA |
| `QUANTUM_RESISTANT` | No quantum action needed | AES, SHA-256, HMAC-SHA-256 |

An item has one status: the most urgent one, in the order of this table.

**Almost every app has many `QUANTUM_VULNERABLE` items.** RSA and elliptic curves are in TLS, in signatures and in APK
signing. This is normal today. It is input for a migration plan, not a reason to stop a release.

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

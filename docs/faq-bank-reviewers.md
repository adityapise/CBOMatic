# FAQ for bank reviewers

You received a CBOM that a supplier made with CBOMatic. This page explains how to read it and what you can ask.

## The basics

**What is CBOMatic?**
A free, open-source, offline tool. It reads a built Android app and lists the cryptography it finds. The supplier runs it on
its own computer. We never see the app or the results.

**Is this an official format?**
The CSV files follow the CERT-In Table 9 field layout (Technical Guidelines v2.0, dated 09.07.2025) and the SBI Appendix-T
form. `cbom.cdx.json` is CycloneDX 1.7, an open standard. CBOMatic is independent: CERT-In, SBI and other banks have not
endorsed it.

**Does this CBOM prove that the app is secure?**
No. It is an inventory aid, not an audit opinion or a certification. It says which cryptography was found, and where.

**Which file do I open first?**
The signed PDF or `submission.html`. It holds all tables, the footnotes, the coverage level and the signature block. The CSV
files and `cbom.cdx.json` hold the same inventory for your tools.

## Five things to check

1. **Is it the right app?** Compare package name, version and the SHA-256 of the scanned file in `certin-product.csv` with
   the delivered app.
2. **Which build was scanned?** Look at "Artefact role":
   - `shipped`: the supplier says that this is the delivered file. Its SHA-256 must be equal to that of your file.
   - `pre-protection` or `pre-play`: a build from before the protector or Google Play changed it. The SHA-256 is then
     different. The link to the delivered app is the supplier's statement in the cover letter.
   - `unknown`: the supplier did not say. Ask.
3. **What is the coverage?** See below.
4. **Which options were used?** Row 2 of each CSV file lists everything that differs from the default, for example another
   rule pack.
5. **What is declared?** The column `[CBOMatic] Source` says `observed` (found in the app), `declared` (the supplier's
   statement), `observed+declared` or `conflict`.

## Coverage

**What does REDUCED or MINIMAL mean?**
The tool could not read all code of the app. The list is a lower bound: there can be more cryptography than shown. The row
"Coverage of this inventory" in the Appendix-T form gives the signals that lowered the level.

**Should I reject a CBOM with MINIMAL coverage?**
Not automatically. Ask for the reason:

| Reason | What you can ask for |
|---|---|
| A protector hides the code | a scan of the same release before protection |
| The app can load more code while it runs (`DYNAMIC-LOAD`) | ask which code is loaded and where it comes from; scan that code too |
| Flutter or .NET app | this is expected; ask for a separate list of the cryptography in the Dart or .NET code |
| React Native app | this is expected: of the JavaScript code only calls into known builds of crypto-js, node-forge and jsencrypt in Hermes bytecode are read. Ask for a separate list of the cryptography in the rest |
| Only one part of a split app was scanned | a scan of the AAB or of all split APKs |

**Does FULL mean that nothing is missing?**
No. Some things stay invisible in static analysis, for example algorithm names that the app builds at run time.

## The content

**Why are cells marked F1 to F7?**
The app file cannot show these values. The footnotes at the end of each file give the reason. The supplier can declare
values marked F3. The [field mapping](field-mapping.md) lists every field.

**Why is the TLS version "platform default"?**
The app leaves the choice to Android, so it depends on the phone. The cell shows the range. This is normal.

**Why does it say QUANTUM_VULNERABLE everywhere?**
RSA and elliptic curves are in almost every app, in TLS and in signatures. A large quantum computer could break them. It is
input for a migration plan, not a defect of this app.

**The app uses RSA for APK signing. Can the supplier change that?**
Not alone. It also depends on Android and Google Play. The report puts such items under "Depends on Android/Play or a library
owner".

**What do WEAK_NOW and ACTION_REQUIRED mean?**
`WEAK_NOW`: weak or disallowed today. Ask for a fix or a reason with a date. `ACTION_REQUIRED`: there is a date or an
operational risk, for example a certificate pin that will stop working. All statuses: [reading-results.md](reading-results.md).

**Where are the keys of the supplier's servers?**
Not in this CBOM. It covers the Android app only. Ask for a separate inventory of the servers.

**Are there secrets in these files?**
No private or secret key values. A hard-coded key is reported by type and size. The files still show weak points of the app,
so treat them as confidential.

## Checking it yourself

**Can I validate the CycloneDX file?**
Yes, offline: `cbomatic validate cbom.cdx.json`, or any other validator for CycloneDX 1.7.

**Can I repeat the scan?**
Yes, if you have the scanned file and are authorised to assess it. Use the same tool version, options, supplement file and
evaluation date (`--as-of`). The inventory is then the same. Only the date of the run and a random serial number differ. If
both sides use `--reproducible`, all files except `scan.log` are identical byte for byte.

**Can CBOMatic compare a CBOM with the delivered app?**
Not in v0.1. This is planned for a later version.

**How good is the detection?**
The [validation report](validation/v0.1.md) shows results on test apps, with the known blind spots.

# Submitting a CBOM to SBI, PSB and other banks

This page describes a normal routine. **Your contract or tender decides** what you must send, in which form and when.
CBOMatic follows the CERT-In Table 9 field layout and the SBI Appendix-T form; it does not decide whether a bank accepts
your submission.

## Before the first submission

1. Read the CBOM clause in your tender or contract. The form has different names in different SBI documents (Appendix-T,
   Appendix-S, Annexure-D, Annexure-J). CBOMatic uses the form of RFP SBI/CC/DB/DB-Consumer/I&SP/RFP/2026-27/02.
2. Ask the bank three questions:
   - Do you want the summary form, or the form repeated for every item? CBOMatic can write both (`--appendix-t summary`
     or `--appendix-t per-asset`).
   - Do you want CSV files, a signed PDF, or both?
   - Can your system read CycloneDX 1.7?
3. Choose the right file to scan: [which-file.md](which-file.md).

## For every submission

**1. Scan the release build**, with your supplement:

```powershell
cbomatic scan app-release.apk --supplement supplement.yaml --artefact-role pre-protection --bundle
```

**2. Read `READ-ME-FIRST.txt`.** Is the coverage what you expect? Is the exit code 0? Which open items are listed?

**3. Fix or explain the findings.** Look at "Fix before release" in `internal/report.html`. Fix these, build again and scan
again. If you cannot fix one, write the reason and a date in the cover letter.

**4. Fill in the open items.** Items with `[F3]` belong in the supplement file: [supplement.md](supplement.md). Items with
`[F2]` depend on run-time values. v0.1 has no supplement field for them; explain them in the cover letter if the bank
asks. Then scan again.

**5. Check the CBOM file:**

```powershell
cbomatic validate cbom.cdx.json
```

**6. Print and sign.** Open `submission/submission.html` in a browser and print it to PDF. Sign the block on the last page.

**7. Write the cover letter:** [cover-letter-template.md](cover-letter-template.md).

## What to send, what to keep

| Send (folder `submission/`) | Content |
|---|---|
| `submission.html`, printed to PDF and signed | all tables, footnotes and the signature block |
| `cbom.cdx.json` | the CycloneDX 1.7 CBOM, for machines |
| `certin-product.csv` | the Table 8 product data |
| `certin-algorithms.csv`, `certin-keys.csv`, `certin-protocols.csv`, `certin-certificates.csv` | the CERT-In Table 9 field layout, one file per group |
| `sbi-appendix-t.csv` | the SBI form |
| your cover letter | what was scanned, what is declared, what is planned |

With `--bundle`, the zip `<appId>_<versionName>_cbom.zip` holds the folder `submission/`.

**Keep the folder `internal/` in your company.** The report and `findings.csv` explain your weak points in detail.

**Exception: the RBI drafts.** If a bank asks for the inventory or the vendor questions of the RBI Q-SAFE committee report,
run the scan with `--format all,rbi`. Complete `internal/rbi-annex-iii.csv` and `internal/rbi-annex-v.csv`, have them
checked, and send only those two files from `internal/`. They name weak algorithms and hard-coded keys, so treat them as
confidential.

**`submission/` is confidential too.** `cbom.cdx.json` holds the status of every item, the findings, and the class names
where they were found. Send it only over the channel that the bank names, not by open e-mail.

## If you supply a library (SDK)

New in version 0.2. Scan your AAR or JAR and send the files to the app vendor, or to the bank if it asks you. Each bank file says that it is a
library's. The app that uses the library needs its own CBOM. SBI's Appendix-T form covers the whole app, so your file is
only the library's part of it. The bundle is named `<name>_<version>_cbom.zip`.

## When to send an update

The rule differs per bank. A PSB tender asks for an update **every quarter or within 15 days of a material change**. The SBI
tenders that we read ask for one **after any material change** and **when the bank, a regulator or an auditor asks**, without a
number of days. A simple routine that fits both:

| When | Do |
|---|---|
| Every release | Scan in CI. Keep the output folder with the release |
| Something important changes: a new or removed algorithm, key, pin, certificate, TLS setting or crypto library, or a new signing key | Send an update within 15 days. Your contract decides what is "material" |
| Every quarter | Send the current CBOM, also if nothing changed. Write "no change since ..." in the cover letter |
| A new version of CBOMatic | Scan the old build again before you compare. A newer version can find more in the same app |

Keep for each submission: the scanned file, the output folder, the supplement file and the signed letter. `scan.log` and
`summary.json` show the tool version and the options.

v0.1 does not compare two CBOMs. To compare by hand, make both scans with the same version and options, and compare the
CSV files.

## If the bank rejects it

Ask which field or which format is the problem, and look in [field-mapping.md](field-mapping.md) and in the
[FAQ for bank reviewers](faq-bank-reviewers.md). Please also open the
[issue](../../../issues) "A bank rejected my CBOM" and tell us what the reviewer asked for.

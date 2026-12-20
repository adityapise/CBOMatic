# CBOMatic

![Free](https://img.shields.io/badge/price-FREE-brightgreen?style=for-the-badge)
![Offline](https://img.shields.io/badge/runs-100%25%20OFFLINE-blue?style=for-the-badge)
![No upload](https://img.shields.io/badge/your%20app-NEVER%20UPLOADED-blueviolet?style=for-the-badge)
![Open source](https://img.shields.io/badge/source-OPEN%20(Apache--2.0)-lightgrey?style=for-the-badge)

**Turn your Android release (iOS planned for mid-2027) into the CBOM your bank asks for: free, offline on your
laptop, in minutes, with evidence for every line and an honest statement of what a binary cannot show.**

> [!IMPORTANT]
> **Free and offline, by design.**
> - **Free:** every scan and every output in this README (CycloneDX CBOM, CERT-In and SBI layouts, submission page,
>   report) cost nothing. No trial, no account, no per-app fee.
> - **Offline:** CBOMatic runs entirely on your own laptop. It needs no internet connection, sends no telemetry and
>   never uploads your APK, your code or your results anywhere. Your confidential build stays with you.
> - **Open source:** the code will be published under Apache-2.0, so your security team can check exactly what it
>   does.

> Status: in development. First release (v0.1.0) planned for **January 2027**. This repository holds the
> documentation, sample outputs and blank templates today; the tool's source code follows with the release.

---

## Why this exists

Indian banks have started asking their app vendors for a **Cryptographic Bill of Materials (CBOM)**: a list of
every algorithm, key, certificate and protocol an app uses. The request comes through the CERT-In Technical
Guidelines on SBOM/QBOM/CBOM/AIBOM/HBOM (v2.0) and bank tender clauses such as SBI's Appendix-T. The same kind of
cryptographic inventory is increasingly asked for elsewhere too, for example for payment apps and for the
planned move to post-quantum cryptography.

Building that list by hand is slow and error-prone. CBOMatic builds it from the app file you already ship.

## What it will do (v0.1)

You give it your release **APK or AAB**. It reads the file on your own machine (nothing is uploaded, no network
use) and produces:

| Output | What it is |
|---|---|
| CycloneDX 1.7 CBOM (`.cdx.json`) | The machine-readable inventory, validated offline against the official CycloneDX 1.7 schemas |
| CERT-In Table 8 and Table 9 CSVs | Product sheet plus one CSV each for algorithms, keys, protocols and certificates, with column names exactly as in the CERT-In guideline |
| SBI Appendix-T CSV | The SBI form layout, filled in summary mode |
| `submission.html` | A printable page with the tables, footnotes, disclaimer and a signature block for your submission |
| Report (`report.md`, `report.html`) | What was found, what to fix before release, what to plan, and why |
| `summary.json` | Counts and status for scripts and CI |

Every line in the inventory points to its evidence (file, class or library, and where the value came from).

### What it looks at

- Crypto API calls in your code and in bundled libraries (Java/Kotlin DEX code), with the constant values used
  (algorithm names, key sizes, modes)
- Network Security Config, TLS stacks, certificate pins (including OkHttp pins) and old TLS versions
- APK signing (v1 to v3.1, and v3.2 signing blocks), certificates, embedded keys and keystores
- Native libraries (versions of OpenSSL, BoringSSL and similar) and post-quantum markers
- Which parts of the app could not be analysed (protected, encrypted or packed code), graded as a **coverage
  level** shown on every output

### Quantum readiness

Each item gets a status (for example "weak now", "quantum vulnerable", "quantum resistant", "post-quantum",
"hybrid") with the reason and a dated "what to do" line, based on NIST, CERT-In and Android guidance. CBOMatic
reports facts and evidence; it does not issue audit opinions or certifications.

### What a binary cannot show

Some fields in the bank forms cannot be read from an app file (for example key storage on your servers, or
key rotation procedures). CBOMatic marks each of these clearly with a footnote instead of guessing, so you know
exactly what to fill in by hand.

## Who it is for

- **App vendors and fintechs** that build Android apps for banks and must submit a CBOM
- **Banks' vendor-management and security teams** that receive those submissions
- **Auditors** who add a CBOM to a mobile application audit

## Coming in this repository

- [ ] Field-mapping guide: every CERT-In Table 9 and SBI Appendix-T field, where it comes from in an Android app,
      and which fields must be filled by hand
- [ ] "Check your certificate pins before 15 March 2027": manual steps with standard tools
- [ ] Sample outputs from our own demo banking app (never a real bank's app)
- [ ] Blank templates: Table 8, Table 9 (four groups), SBI Appendix-T, cover letter
- [ ] FAQ for vendors and bank reviewers

## Roadmap

| When | What |
|---|---|
| Now | Documentation, samples and templates in this repository |
| Early January 2027 | Pre-release for a small group of vendor testers |
| **January 2027** | **v0.1.0**: Windows-first release (Linux too), source code, guide "CERT-In CBOM for Android vendors" |
| Spring 2027 | AAR/SDK input (CBOMs for SDKs used inside bank apps), XLSX output |
| **Mid-2027** | **iOS support**: scan your own unencrypted IPA build, same outputs as for Android |
| Later in 2027 | Comparing a vendor's CBOM with the delivered app, more rule packs |

## Get involved

- **Questions and feedback:** use [GitHub Discussions](../../discussions).
- **Want to try the pre-release with your own app?** Write to **cbomatic@gmail.com** (or start a discussion titled
  "Early access") with your company name and the kind of app. Please do not send app files: pre-release testers
  scan their own builds on their own machines, and nothing is sent to us.

## Licence

The documentation and templates in this repository are licensed under
[Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/)
(see [LICENSE](LICENSE)).
The tool's source code will be released under the Apache License 2.0.

## Disclaimer

CBOMatic is an independent project. It is not affiliated with or endorsed by CERT-In, the State Bank of India,
the Reserve Bank of India or any other bank or authority. Field layouts follow the publicly available CERT-In
guideline and bank tender documents. The tool is an inventory aid, not an audit opinion or a certification.

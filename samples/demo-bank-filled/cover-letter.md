# Sample cover letter

This is `docs/cover-letter-template.md`, filled in for the CBOMatic demo bank app. The companies, the order number and all
plans are invented. The app has these findings on purpose. The hashes, versions and counts are those of the scan in this
folder.

---

Example Fintech Pvt Ltd, 1 Example Road, Pune

31 December 2026

To: Example Bank Ltd, IT Procurement

Subject: Cryptographic Bill of Materials (CBOM) for droidcbom demo bank (test fixture), version 0.1-demo (1)

Reference: purchase order EXAMPLE-001, clause "CBOM"

Dear Sir or Madam,

Please find enclosed the Cryptographic Bill of Materials for the software named above. This is our first submission.

**1. What was scanned**

| | |
|---|---|
| Product and package name | droidcbom demo bank (test fixture), dev.droidcbom.demobank |
| Version | 0.1-demo (1) |
| Scanned file | demo-bank-r8-universal.apk |
| SHA-256 of the scanned file | 149314f5616e2b953367a6b2ecc1c604aa913424b7631b90e7f485c65d7443c7 |
| Artefact role | shipped |
| SHA-256 of the app-signing certificate | 497aa10143a3c4ee864379671b3b86a01f3299129de8ff2fc361a43784781248 |
| Tool and rule pack | CBOMatic 0.1.3, rule pack default 2026.12.1 |
| Evaluation date | 2026-12-31 |
| Coverage level | REDUCED, 99.88% of code bytes analysed |

The scanned file is the file that we deliver to you.

**2. How the inventory was made**

The inventory was made by static analysis of the app file. It is an inventory aid, not an audit opinion or a
certification. Fields marked "declared" are our own statements. Fields marked with a footnote (F1 to F7) cannot be read
from an app file; the footnotes give the reason.

The coverage is REDUCED because the app uses much reflection, which the tool cannot follow. The inventory is therefore a
lower bound. We add from our own knowledge: the app encrypts its local database with SQLCipher. The CBOM names this
library, but the tables do not list the algorithms inside it.

One pinned key belongs to a public certificate authority (Amazon Root CA 3). We do not know its creation and activation
dates, so these two fields are open.

**3. Open findings and plan**

| Item | Finding | Our action | Date |
|---|---|---|---|
| TLS | FIND-TRUST-ALL (CRITICAL): a TrustManager accepts every certificate | Remove it | version 0.2, 31 January 2027 |
| AES-128-bit-hardcoded-key | FIND-HARDCODED-KEY (HIGH): the key is in the app code | Replace it with a key in the Android Keystore; stop using the old key | version 0.2, 31 January 2027 |
| Amazon Root CA 3 | PIN-P256-PUBLIC-CA (HIGH): the app pins a public P-256 CA key | Pin our own server key and a backup key | version 0.2, 31 January 2027 |
| pinned key | PIN-NO-BACKUP (MEDIUM): only one pin | Fixed together with the item above | version 0.2, 31 January 2027 |
| AES-ECB | WEAK-AES-ECB (MEDIUM): the mode shows patterns of the data | Change to AES-GCM | version 0.2, 31 January 2027 |
| RSA-PKCS1-1.5-2048 | WEAK-RSA-PKCS1V15-ENC (MEDIUM): old padding | Change to RSA-OAEP with SHA-256 on the app and the server | version 0.3, 31 March 2027 |
| RSA and EC items | QUANTUM_VULNERABLE | Migration plan for key transport and signatures | plan by 31 December 2027 |

**4. Changes since the last submission**

None: this is the first submission.

**5. Next update**

We will send the next update with version 0.2, by 15 February 2027, or within 15 days of a material change.

Enclosed: signed PDF of submission.html, cbom.cdx.json, certin-*.csv, sbi-appendix-t.csv

Contact for questions: compliance team, Example Fintech Pvt Ltd

Yours sincerely,

(signature and seal)

Authorised signatory, Example Fintech Pvt Ltd

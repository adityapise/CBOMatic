# Cover letter template

Copy the text below onto your letterhead. Replace everything in `[square brackets]` and delete what does not apply. The
values are in `READ-ME-FIRST.txt`, `certin-product.csv` and `internal/summary.json`.

The letter is **your** statement. CBOMatic does not check what you write here. Ask your legal team before you sign.

---

[Company name and address]

[Date]

To: [Bank, department, contact person]

Subject: Cryptographic Bill of Materials (CBOM) for [product name], version [versionName] ([versionCode])

Reference: [tender, contract or purchase order number and the clause that asks for the CBOM]

Dear [name],

Please find enclosed the Cryptographic Bill of Materials for the software named above. This is [our first submission /
the quarterly update for [quarter, year] / an update after a material change on [date]].

**1. What was scanned**

| | |
|---|---|
| Product and package name | [product name], [package name] |
| Version | [versionName] ([versionCode]) |
| Scanned file | [file name] |
| SHA-256 of the scanned file | [artefact SHA-256] |
| Artefact role | [shipped / pre-protection / pre-play] |
| SHA-256 of the app-signing certificate | [SHA-256] |
| Tool and rule pack | CBOMatic [tool version], rule pack [rule-pack version] |
| Evaluation date | [evaluation date] |
| Coverage level | [FULL / REDUCED / MINIMAL], [share]% of code bytes analysed |

[Only if the scanned file is not the file that ships:] The scanned file is the same release, built from the same source
version as the delivered app, before [the protector / Google Play] changed it. This is our statement; the inventory
itself does not prove it.

[Only for an SDK:] The SDK was scanned inside a host app. The SHA-256 above belongs to the host app. The SHA-256 of the
delivered SDK file [file name] is [SHA-256].

**2. How the inventory was made**

The inventory was made by static analysis of the app file. It is an inventory aid, not an audit opinion or a
certification. Fields marked "declared" are our own statements. Fields marked with a footnote (F1 to F7) cannot be read
from an app file; the footnotes give the reason.

[Only if the coverage is not FULL:] The coverage is [REDUCED / MINIMAL] because [reason, for example: the main code of
the app is written in Dart, which the tool does not analyse]. The inventory is therefore a lower bound. The part that was
not analysed uses the following cryptography: [your own list, or a date by which you will send it].

[Example for a React Native app:] The coverage is MINIMAL because the main code of the app is JavaScript. The tool
analysed only calls into known builds of crypto-js, node-forge and jsencrypt in the Hermes bytecode; all other JavaScript
was not analysed. The inventory is therefore a lower bound. The rest of the JavaScript code uses the following
cryptography: [your own list, or a date by which you will send it].

**3. Open findings and plan**

| Item | Finding | Our action | Date |
|---|---|---|---|
| [asset name] | [finding] | [fix / replace / accepted, with the reason] | [date] |

[Or:] There are no open findings with severity HIGH or CRITICAL.

**4. Changes since the last submission**

[None / list of new, removed and changed items]

**5. Next update**

We will send the next update by [date], or within [15] days of a material change.

Enclosed: [signed PDF of submission.html, cbom.cdx.json, certin-*.csv, sbi-appendix-t.csv]

Contact for questions: [name, e-mail, phone]

Yours sincerely,

[Signature]

[Name and position of the authorised signatory, seal]

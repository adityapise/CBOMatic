# CERT-In CBOM: a guide for Android app vendors

By Aditya Pise

You supply an Android app to an Indian bank. The bank asks for a **CBOM**, a Cryptographic Bill of Materials. This guide
explains what that is, what goes into each field, and which fields an app file cannot answer.

It also has a section with a date: section 5, "Check your pins before 15 March 2027".

**This is an explainer, not legal advice.** The author is not affiliated with CERT-In, SBI or any other bank, and none of
them has endorsed this guide. Your contract decides what you must send. The sources were read in December 2026. Tenders and
guidelines change, so read the current text before you act.

Numbers in square brackets, such as [1], point to the list "Sources" at the end.

## 1. What the banks ask for

A CBOM is a list of the cryptography in a product: algorithms, keys, protocols and certificates.

**CERT-In** published *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM*, version 2.0, dated 09.07.2025 [1].
Two tables matter for you:

- Table 8, pages 44-45: 11 elements about the product [1].
- Table 9, pages 45-48: 30 fields about each cryptographic asset, in four groups [1].

The guideline says that suppliers of software with cryptographic technologies "must provide a complete CBOM and/or QBOM" [1].
For a vendor, the duty usually arrives through the tender or the contract. Two public examples:

| | State Bank of India (SBI) | Punjab & Sind Bank (PSB) |
|---|---|---|
| Document | RFP SBI/CC/DB/DB-Consumer/I&SP/RFP/2026-27/02, dated 21.08.2026 [2] | Addendum 1, dated 08.04.2026, to bid GEM/2026/B/7366718 for debit card kits [4] |
| Who must deliver | the service provider, where applicable to what it supplies [2] | the service provider, for all software used in the service [4] |
| Form | Appendix-T, page 188. It has the same field names as Table 9 [2] | "as per CERT-IN guidelines". A self-declaration on letterhead, with 13 fields for each component, plus machine-readable files [4] |
| First delivery | at onboarding [3] | before deployment [4] |
| Updates | upon any material change, and when the bank, a regulator or an auditor asks [3] | "quarterly or within 15 days of any material change" [4] |

Three things to notice:

- **The update rule is not the same everywhere.** "Quarterly or within 15 days" is the text of the PSB document [4]. The SBI
  clause names no number of days in the parts that we read [3]. CERT-In itself recommends reviews at least every quarter
  (section 8.4.2) [1].
- **The name of the SBI form changes.** It is Appendix-T in one RFP [2] and Appendix-S in another [3]. Look for the title
  "Cryptographic Bill of Material (CBOM)".
- **These clauses are not only for app projects.** The PSB example is a tender for debit cards [4].

**A simple routine that fits both examples:** make a new CBOM for every release. Send it every quarter. Send it within 15
days when something important changes, for example an algorithm, a key, a pin, a certificate, a TLS setting or a crypto
library. Your contract decides what "material" means.

**Ask the bank before the first delivery:**

1. The SBI form has only one "Details" column [2]. Do you want one summary, or the form repeated for every asset?
2. Do you want CSV files, a signed PDF, or both?
3. Which machine-readable format and version can your system read? CERT-In names SPDX and CycloneDX as examples [1].

More about the routine: [Submitting to banks](../submitting-to-banks.md). A letter to start from:
[cover letter template](../cover-letter-template.md).

**Empty tables to fill in:** the [blank templates](templates/README.md) have both CERT-In tables and the SBI form as CSV files.
The [field mapping for filling them in by hand](field-mapping.md) says where to find each value.

## 2. The fields, explained for an Android app

The field names below are spelled exactly as in the CERT-In tables [1]. Keep this spelling, also the lower-case `id`,
`state` and `size`. The SBI form uses the same Table 9 names [2].

The last column says whether an app file (APK or AAB) can show the value:

- **yes**: it is in the file
- **partly**: it is often there, but not always
- **no**: you must know it yourself

### Table 9: Algorithms

One entry for each algorithm that the app uses.

| Field | What to write for an Android app | In the app file? |
|---|---|---|
| Name | the algorithm with its size and mode, for example `AES-128-GCM` | partly: the size can be missing |
| Asset Type | `algorithm` | yes |
| Primitive | the kind of algorithm: block cipher, hash, signature, key agreement | yes |
| Mode | for ciphers, for example `gcm` or `cbc`. For a hash: not applicable | partly |
| Crypto Functions | what the app does with it: encrypt, decrypt, sign, verify, digest, key generation | partly |
| Classical security level | the strength in bits against a normal computer, for example 128 for AES-128 | partly: it needs the key size |
| OID | the object identifier, if the algorithm has one | yes, it follows from the name |
| List | all algorithms that the product uses, in one list | partly |

`List` is one list for the whole product. CERT-In describes it as the algorithms that the system employs [1].

### Table 9: Keys

Never write the value of a private or secret key into a CBOM. The fields ask only for data *about* the key.

| Field | What to write for an Android app | In the app file? |
|---|---|---|
| Name | a name that you choose, for example "APK signing key" or the Android Keystore alias | partly |
| Asset Type | `key` | yes |
| id | your identifier for the key, for example the Keystore alias or the ID in your key management system | partly |
| state | for example active, revoked or expired | no |
| size | the key length in bits | partly |
| Creation Date | when the key was made | no |
| Activation Date | when the key was first used | no |

**Keys in the Android Keystore are special.** The app holds only the recipe. Every phone makes its own key. So there is no
single creation date and no single state. Write "per device" and explain it in the cover letter.

**A secret key inside the app is a security problem, not only a CBOM entry.** Anybody can take it out of the APK. Fix it
first.

### Table 9: Protocols

| Field | What to write for an Android app | In the app file? |
|---|---|---|
| Name | `TLS` for almost every app. CERT-In names TLS, IPsec and SSH as examples [1] | yes |
| Asset Type | `protocol` | yes |
| Version | the TLS versions that the app sets. Most apps set none | partly |
| Cipher Suites | the suites that the app sets. Most apps set none | partly |
| OID | not applicable for TLS | - |

If the app sets nothing, Android chooses the version and the suites. They then depend on the phone and on your server. Write
"platform default" and the Android versions that you support.

### Table 9: Certificates

Typical entries are the certificate that signs the APK, certificate files inside the app, and public CAs that the app pins.

| Field | What to write for an Android app | In the app file? |
|---|---|---|
| Name | a clear name, for example the common name of the certificate | yes |
| Asset Type | `certificate` | yes |
| Subject Name | from the certificate | yes |
| Issuer Name | from the certificate | yes |
| Not Valid Before | from the certificate | yes |
| Not Valid After | from the certificate | yes |
| Signature Algorithm Reference | the algorithm of the signature on the certificate, for example `SHA256withRSA` | yes |
| Subject Public Key Reference | the type, the size and a fingerprint of the public key | yes |
| Certificate Format | `X.509` | yes |
| Certificate Extension | the **file** extension, for example `.crt` | partly |

**Certificate Extension is easy to misread.** CERT-In means the file extension: "It is commonly .crt" (page 48) [1]. It does
not mean the X.509 extensions. The APK signing certificate is often not a separate file, so it has no file extension.

**A pin is only a hash.** For a pinned CA, the app holds none of the certificate fields. You must get the certificate from
the CA.

### Table 8: Product

Table 8 is shared by QBOM and CBOM [1]. A QBOM describes quantum devices, so some elements do not fit an app. Do not leave them
empty. Write "not applicable" and the reason.

| Element | What to write for an Android app | In the app file? |
|---|---|---|
| Model Name | app name and package name | yes |
| Version | version name and version code | yes |
| Vendor & Origin Information | your company and country | no |
| License Information | the licence of your product | no |
| Cryptographic Asset | a pointer to your Table 9 lists | yes |
| Communication Protocol | the protocols, normally TLS | yes |
| Hardware | not applicable: software only | - |
| Software Dependencies | your libraries; attach your SBOM | partly |
| Environmental Impact | not applicable: software only | - |
| Vulnerabilities | known vulnerabilities; attach your SBOM or VEX | no |
| Attestations | the digital signature of the document, or your signed letter | no |

The [field mapping page](../field-mapping.md) of this project lists every field again, with the text that a tool can write if
the value is missing.

## 3. What an app file can and cannot show

Reading an app file without running it is called static analysis. It is a good start, but it has limits.

| An app file can show | An app file cannot show |
|---|---|
| calls to crypto functions, with constant names such as `AES/GCM/NoPadding` | names and sizes that the app builds or downloads when it runs |
| the network security config, and pins in the app | the TLS version that a real connection uses |
| the certificate that signed this file | the Google Play app-signing certificate, if you scan an AAB |
| certificate and key files inside the app | state, creation date and activation date of keys |
| crypto libraries in the app | keys and certificates on your servers and in HSMs |
| | code that a protector hides, and code that is downloaded later |

Cross-platform apps need extra care. In Flutter, React Native and .NET apps, most of the app's own code is not in the normal
Android code files (DEX). A tool that reads only DEX sees the smaller part. Add your own list for the rest. In a React
Native app most of that code is JavaScript, which a tool may read only in part or not at all: the tool has to say which.

**How to declare what the file cannot show:**

1. **Find the owner.** The release team knows the signing key. The backend team knows the servers. The supplier of an SDK
   knows its keys.
2. **Keep the answers in one file** next to your source code. Update it with each release. Then you do not start again
   every quarter.
3. **Mark each value** as "observed" (found in the app) or "declared" (your statement). The reviewer must see the
   difference.
4. **Do not guess.** "Not visible in the app binary" is an honest answer. Give the reason in the cover letter.
5. **Say how much was read.** If part of the code could not be analysed, write that the list is a lower bound.

## 4. Which file to scan

**Scan your release build from before the protector.** Use the build with R8, as you ship it, but without the third-party
protector. A protector hides code, and hidden code cannot be listed.

| Your situation | Scan this |
|---|---|
| No protector, you upload to Google Play | the AAB that you upload |
| No protector, you deliver an APK | that APK |
| The protector runs inside your Gradle build | an extra build type without it, for example `cbomRelease` |
| The protector runs on the finished file | the file that goes into the protector |

Build the extra build type from the same commit and version as the real release. Tell the bank which file you scanned, and
write its SHA-256 into the cover letter. The hash is different from that of the protected app, so explain why.

**AAB or APK?** Both work, with these differences:

- An AAB has all modules and all device types. It is the most complete input.
- An AAB is signed with your upload key. If you use Play App Signing, Google signs the installed app with another key. Take
  that certificate from the Play Console and declare it.
- An app installed from Google Play is often split into several APK files. Scan all of them together, not only `base.apk`.

Do not scan a debug build. It has other code and another signer. The Gradle example and more cases are on the page
[Which file to scan](../which-file.md).

## 5. Check your pins before 15 March 2027

### What changes

Google's Chrome team wrote on 3 December 2026: "As of March 15, 2027, Chrome intends to stop trusting Certification
Authority (CA) keys using ECDSA P-256 (secp256r1)" [5]. This is about certificate chains "that lead to a root included in the
Chrome Root Store" [5].

| In scope | Not in scope |
|---|---|
| P-256 keys of **root and intermediate CAs** in chains to the Chrome Root Store [5] | the key of your own server certificate (the leaf) [5] |
| | a private CA, for example your company's own CA [5] |

**What about Android?** Google's Android team wrote on 29 December 2026 that Android "plans to distrust public P-256 root and
intermediate certificates shortly after Chrome's transition in March 2027" [7]. It is a plan, and the post gives **no exact
day**. Leaf certificates with P-256 "remain accepted" [7]. Its advice to app developers: "Remove or update hardcoded pins",
"especially those using P-256 in their chain, before March 2027" [7].

### Why this can stop your app

A pin says: "connect only if this key is in the certificate chain". Many apps pin the key of a public CA.

Public CAs are moving to other keys. Google writes that its own CA, Google Trust Services, "is transitioning away from P-256
issuing intermediates toward P-384+ and RSA chains" [6]. One day your server gets its next certificate from a new CA key. The
old pin does not match the new chain. **The app then cannot connect**, on every phone that still has the old version.

So the problem is the pin, not weak cryptography. It can happen before or after 15 March 2027, on the day when your server
certificate is replaced.

You can check this by hand in four steps.

### Before you start

- `apkanalyzer` is part of the Android SDK command-line tools. It reads APK files. For an AAB, use an APK built from it.
- `openssl` is on most Linux systems. On Windows, you can use the one in Git for Windows, normally
  `C:\Program Files\Git\usr\bin\openssl.exe`.
- Work in a new, empty folder. Replace `app.apk` and `api.example.com` with your own names.
- Check only apps and servers that are yours, or that you are authorised to check.

Each block of commands has a mark. **[tested]** means that we ran it as written. **[untested]** means that we did not. We ran them on
Windows (PowerShell 5.1 and 7) and Ubuntu on 24 December 2026, with our own test app and a public web server in place of the
example names.

### Step 1: Find pins in the network security config

First, look whether the app has this config. If the first command prints nothing, go to step 2. The second command shows the
configurations of the XML files, for example `default` and `v24`.

**[tested]** Linux:

```bash
apkanalyzer manifest print app.apk | grep networkSecurityConfig
apkanalyzer resources configs --type xml app.apk
```

**[tested]** Windows PowerShell:

```powershell
apkanalyzer manifest print app.apk | Select-String networkSecurityConfig
apkanalyzer resources configs --type xml app.apk
```

Next, find the path of the file inside the APK. The name is often `network_security_config`. If yours is different, use the
name from your source code. A release build can shorten the path to something like `res/8G.xml`.

**[tested]** Linux and Windows PowerShell:

```text
apkanalyzer resources value --config default --type xml --name network_security_config app.apk
```

Last, print the file. Use the path from the command before.

**[tested]** Linux and Windows PowerShell:

```text
apkanalyzer resources xml --file res/xml/network_security_config.xml app.apk
```

Write down every `<pin>` value and the `<domain>` that it belongs to. If there is more than one configuration, repeat the last
two commands for each of them.

Look at `<trust-anchors>` too. If it lists only certificate files from the app (`@raw/...`), the app trusts only these CAs.
Treat each of them like a pin.

### Step 2: Find OkHttp pins in the code

OkHttp pins are text that starts with `sha256/` or, in old code, `sha1/`.

**[tested]** Linux:

```bash
unzip -p app.apk 'classes*.dex' | strings | grep -oE 'sha(256/[A-Za-z0-9+/]{43}|1/[A-Za-z0-9+/]{27})=' | sort -u
```

**[tested]** Windows PowerShell (no `unzip` or `strings` needed):

```powershell
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path .\app.apk).Path)
$pins = foreach ($entry in $zip.Entries) {
    if ($entry.FullName -notlike 'classes*.dex') { continue }
    $stream = $entry.Open()
    $buffer = New-Object IO.MemoryStream
    $stream.CopyTo($buffer)
    $stream.Dispose()
    $text = [Text.Encoding]::GetEncoding(28591).GetString($buffer.ToArray())
    [regex]::Matches($text, 'sha(256/[A-Za-z0-9+/]{43}|1/[A-Za-z0-9+/]{27})=') | ForEach-Object { $_.Value }
}
$zip.Dispose()
$pins | Sort-Object -Unique -CaseSensitive
```

The result has the pins but not the host names. Search your source code for each pin to find its host.

**No result does not prove that there is no pin.** This step does not see pins in native libraries, in Dart or JavaScript
code, in encrypted strings, in split APKs that you did not check, or in a configuration that the app downloads. Ask your
developers and your SDK suppliers too.

### Step 3: Look at the CA keys of each pinned host

First, save the certificates that the server sends.

**[tested]** Linux:

```bash
openssl s_client -connect api.example.com:443 -servername api.example.com -showcerts </dev/null > chain.txt
awk '/BEGIN CERTIFICATE/{n++; on=1} on{print > ("cert" n ".pem")} /END CERTIFICATE/{on=0}' chain.txt
```

**[tested]** Windows PowerShell:

```powershell
"Q" | openssl s_client -connect api.example.com:443 -servername api.example.com -showcerts | Out-File chain.txt -Encoding ascii
$found = [regex]::Matches((Get-Content chain.txt -Raw), '(?s)-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----')
for ($i = 0; $i -lt $found.Count; $i++) {
    Set-Content -Path "cert$($i + 1).pem" -Value $found[$i].Value -Encoding ascii
}
```

Then look at the key of each certificate.

**[tested]** Linux:

```bash
for f in cert*.pem; do
  echo "== $f"
  openssl x509 -in "$f" -noout -subject -issuer
  openssl x509 -in "$f" -noout -text | grep -E 'Public Key Algorithm|ASN1 OID|CA:(TRUE|FALSE)'
done
```

**[tested]** Windows PowerShell:

```powershell
foreach ($file in Get-ChildItem cert*.pem) {
    "== $($file.Name)"
    openssl x509 -in $file.Name -noout -subject -issuer
    openssl x509 -in $file.Name -noout -text | Select-String 'Public Key Algorithm|ASN1 OID|CA:(TRUE|FALSE)'
}
```

How to read the result:

- `CA:TRUE` means that the certificate belongs to a CA. `cert1.pem` is normally your own server certificate.
- `ASN1 OID: prime256v1` means that the key is P-256.
- **Both together mean a P-256 CA.**

Servers usually do not send the root certificate. If your app pins a root, download the root certificate from your CA. Save it
in the same folder as `cert-root.pem`, in PEM format, and run the last commands again.

### Step 4: Calculate the pin of each certificate and compare

**[tested]** Linux:

```bash
for f in cert*.pem; do
  printf '%s  sha256/' "$f"
  openssl x509 -in "$f" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64
done
```

**[tested]** Windows PowerShell (older versions damage binary data in a pipe, so this one works on text):

```powershell
foreach ($file in Get-ChildItem cert*.pem) {
    $pem = openssl x509 -in $file.Name -pubkey -noout
    $der = [Convert]::FromBase64String(($pem | Where-Object { $_ -notmatch '-----' }) -join '')
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($der)
    "$($file.Name)  sha256/$([Convert]::ToBase64String($hash))"
}
```

Compare the values with your pins from steps 1 and 2. In the network security config, the pin has no `sha256/` in front.
This calculation does not work for old `sha1/` pins. Replace those in any case.

### What to do with the result

| Result | What to do |
|---|---|
| A pin matches a **P-256 CA** | **Act now.** See below |
| A pin matches a CA with another key, for example RSA or P-384 | This Chrome change does not name that key. The pin can still fail when the CA changes its chain |
| A pin matches your own server certificate (`cert1.pem`) | Not in scope of the Chrome change. Keep the same key at renewal, or ship a backup pin first |
| A pin matches nothing | Find out what it is: a backup pin, a root, a private CA or an old pin |
| The host has only one pin | Add a backup pin |

If a pin matches a P-256 CA:

1. **Ask your CA** which chain your next server certificate will have, and when.
2. **Release an app update** before the server changes. Pin a key that you control, with a backup pin. Or pin a CA key that is
   not P-256.
3. **Wait until enough users have the update.** Then replace the server certificate. Old app versions keep the old pin.
4. **Test it** with a test server that uses the new chain.

Google's Android post gives the general advice "Avoid pinning root or intermediate certificates" [6]. It also says to "strongly
consider migrating server keys off ECDSA P-256 as well" [6].

A changed pin is a change in your CBOM too. Check whether your contract asks for an update.

<!-- optional paragraph: start (it can be deleted without other changes) -->
## A free tool

The author of this guide also makes CBOMatic, a free, open-source, offline command-line tool. It reads an APK or AAB and writes
a CBOM in the CERT-In Table 9 field layout and in the layout of the SBI form. You do not need it to follow this guide. Its
output is an inventory aid, not an audit opinion. Contact: cbomatic@gmail.com.
<!-- optional paragraph: end -->

## Sources

1. CERT-In, *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM*, version 2.0, dated 09.07.2025. Table 8: pages 44-45. Table 9: pages 45-48. Copy on a Delhi government site: https://fsd.delhi.gov.in/sites/default/files/FS/circulars-orders/6technicalguidelines_on_bom.pdf
2. State Bank of India, RFP SBI/CC/DB/DB-Consumer/I&SP/RFP/2026-27/02, dated 21.08.2026. BOM clause: pages 33-34. Appendix-T: pages 188-190. https://sbi.bank.in/documents/39129/51516783/NOTICE+INVITING+TENDER20260821133311918.pdf
3. State Bank of India, RFP SBI/GITC/IT-Treasury Support & Services/2026/2027/1577, dated 27.11.2026. BOM clause. https://sbi.bank.in/documents/39129/57554832/Final+Draft+RFP+for+Procurement+of+14+Resources+for+Managed+Services+20112026+(1).pdf/b670be04-b41f-feff-206a-101af912f12a?t=1795778756647
4. Punjab & Sind Bank, Addendum 1 dated 08.04.2026 to bid GEM/2026/B/7366718. https://punjabandsind.bank.in/system/uploads/corrigendum/7932_2026040817312982448.pdf
5. Chrome Security Team, "Keeping HTTPS Connections Safe in Chrome", 3 December 2026, updated 11 December 2026. https://blog.google/security/keeping-https-connections-safe-in-chrome/
6. Eric Lynch and Max Bires, "Post-quantum security on Android: From hardware to applications", 10 December 2026. https://blog.google/security/post-quantum-security-on-android/
7. Android Developers Blog, "Securing Android's network connections for the quantum era", 29 December 2026. https://developer.android.com/blog/posts/securing-androids-network-connections-for-the-quantum-era

## Licence

This guide is licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). You may share and adapt it if you credit
the author, Aditya Pise.

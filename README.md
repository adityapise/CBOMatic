# CBOMatic

**Turn your Android release (iOS planned for mid-2027) into the CBOM your bank asks for: free, offline on your
laptop, in minutes, with evidence for every line and an honest statement of what a binary cannot show.**

CBOMatic is a command-line tool. It reads a built Android app (APK, `.apks` set, AAB, or the split APKs of an installed
app) or an Android library (AAR, JAR) and lists the cryptography it finds: algorithms, keys, protocols and certificates.
A list like this is called a CBOM (Cryptographic Bill of Materials).

**Offline, no telemetry.** CBOMatic makes no network connection. It has no telemetry, no update check and no crash
upload. Your app and your results stay on your machine. How this is enforced: [docs/security-pack.md](docs/security-pack.md).

## Start here

**New to this? Follow the [step-by-step guide](docs/start-here.md).** It needs no technical knowledge: download, unzip, type
one line, read the result. It takes about 10 minutes and has a practice app.

| Download | For |
|---|---|
| [Windows](https://github.com/adityapise/CBOMatic/releases/download/v0.2.0/cbomatic-0.2.0-windows-x64.zip) (83 MB) | most people |
| [Linux](https://github.com/adityapise/CBOMatic/releases/download/v0.2.0/cbomatic-0.2.0-linux-x64.zip) (87 MB) | Linux computers and build servers |
| [Checksums: SHA256SUMS.txt](https://github.com/adityapise/CBOMatic/releases/download/v0.2.0/SHA256SUMS.txt) | checking that a download is genuine |

## What you get

| Folder | Files | For whom |
|---|---|---|
| `submission/` | CycloneDX 1.7 CBOM, CSV files in the CERT-In Table 9 field layout, Table 8 product CSV, SBI Appendix-T CSV, printable `submission.html` | the bank |
| `internal/` | report (HTML and Markdown), `findings.csv`, `summary.json`, `scan.log` | your own team |
| top level | `READ-ME-FIRST.txt`: what to send, what to fill in, what the scan could not see | start here |

Optional: `--format all,rbi` also writes two drafts to `internal/`, based on Annex III (inventory) and Annex V (vendor
questions) of an RBI committee report. They help you prepare. They are not an RBI form, and most answers must come from you:
the scan gives evidence for 6 of the 18 questions and answers none of them.

Optional: `--format all,xlsx` also writes `submission/cbom.xlsx`: the CSV tables in one Excel workbook, and a sheet for the
per-component self-declaration that Punjab & Sind Bank asks for. The scan fills only part of that sheet. Fill every
"Vendor to declare" and "Vendor to confirm" cell before you send it.

| CBOMatic is | CBOMatic is not |
|---|---|
| an inventory aid, made by static analysis of the app file | an audit opinion, a certification or a legal statement |
| a list with evidence (file, class, offset) and a coverage level | a promise that nothing was missed: with coverage below FULL the list is a lower bound |
| a view of the Android app | a view of your servers, or of what the app does at run time |
| a detector of protected or packed code | a tool that breaks protection |

## Quickstart: Windows

These steps are for people who use PowerShell. For everyone else: the [step-by-step guide](docs/start-here.md).

You need Windows x64 and PowerShell. You do not need admin rights or Java.

Download [cbomatic-0.2.0-windows-x64.zip](https://github.com/adityapise/CBOMatic/releases/download/v0.2.0/cbomatic-0.2.0-windows-x64.zip) and
[SHA256SUMS.txt](https://github.com/adityapise/CBOMatic/releases/download/v0.2.0/SHA256SUMS.txt) into the same folder. Open PowerShell in that folder and do steps 1 to 4 in the same window.

**1. Check the download.** The last line must print `True`. If it prints `False`, delete the zip and download it again.

```powershell
$version = '0.2.0'
$zip = "cbomatic-$version-windows-x64.zip"
$expected = (Select-String -Path SHA256SUMS.txt -SimpleMatch $zip).Line.Split(' ')[0]
(Get-FileHash -Algorithm SHA256 $zip).Hash -eq $expected
```

**2. Unzip it** to `%LOCALAPPDATA%\Programs\cbomatic`. `Unblock-File` removes the "downloaded from the internet" mark.

```powershell
$programs = "$env:LOCALAPPDATA\Programs"
Unblock-File $zip
Expand-Archive $zip -DestinationPath $programs
Rename-Item "$programs\cbomatic-$version-windows-x64" cbomatic
```

If `Rename-Item` says "access denied", your antivirus is still reading the new files. Wait a moment and run that line
again.

**3. Add it to your user PATH** (once; no admin rights needed).

```powershell
$bin = "$env:LOCALAPPDATA\Programs\cbomatic\bin"
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
[Environment]::SetEnvironmentVariable('Path', "$userPath;$bin", 'User')
$env:Path += ";$bin"
cbomatic version
```

**4. Scan your app.** Use your own release build.

```powershell
cbomatic scan app-release.apk
```

The results are in a new folder below `cbomatic-out`. Open `READ-ME-FIRST.txt` there first.

- **Path length:** the full path of the unzipped program folder may have at most 223 characters. Java does not start
  from a longer one.
- **Update:** delete the folder `%LOCALAPPDATA%\Programs\cbomatic` and do steps 1 and 2 with the new version.
- **Remove:** delete that folder and `%LOCALAPPDATA%\cbomatic`, and take the entry out of your user PATH.
- **Code signing:** the launcher has no Windows code signature in v0.1, so your company's application control may block
  it. Give your IT team the checksum and [docs/security-pack.md](docs/security-pack.md).

## Quickstart: Linux

You need Linux x64. You do not need root or Java. Download
[cbomatic-0.2.0-linux-x64.zip](https://github.com/adityapise/CBOMatic/releases/download/v0.2.0/cbomatic-0.2.0-linux-x64.zip) and
[SHA256SUMS.txt](https://github.com/adityapise/CBOMatic/releases/download/v0.2.0/SHA256SUMS.txt) into the same folder.

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
mkdir -p ~/.local/opt
unzip cbomatic-0.2.0-linux-x64.zip -d ~/.local/opt
export PATH="$PATH:$HOME/.local/opt/cbomatic-0.2.0-linux-x64/bin"
cbomatic version
cbomatic scan app-release.apk
```

Add the `export` line to your shell profile to keep it. Do not make a symbolic link to the launcher: it finds its files
from its own folder.

**Other systems:** `cbomatic-0.2.0-jvm.zip` has no Java inside and needs Java 17 or newer. macOS is untested.

## Flutter, React Native and .NET apps: MINIMAL and exit 5 are expected

The main code of these apps is not Android DEX code, so CBOMatic cannot read it, apart from the few React Native calls below. The coverage level is normally
MINIMAL and the exit code is 5. This is not a fault in your app or in the scan. For a Flutter app the tool says:

> Flutter app: Dart code is not analysed by CBOMatic. The CBOM lists what DEX, native strings, NSC, signing and
> files show. Exit 5 (coverage too low) is the default for MINIMAL coverage; use `--fail-on-coverage none` in CI once
> you have read the coverage section.

For a React Native app the tool says:

> React Native app: of the JavaScript code, only calls into known builds of crypto-js, node-forge and jsencrypt in Hermes
> bytecode are analysed. All other JavaScript is not analysed.

It is never `FULL`: a React Native app with little JavaScript gets `REDUCED`. The list is a lower bound, and a library
that is not listed may still be present. Known versions, what is not seen and how to find a place:
[reading your results](docs/reading-results.md#react-native).

## Scan a library (AAR or JAR)

New in version 0.2. CBOMatic takes an APK, an `.apks` set, an AAB, installed split APKs, or a library file (AAR or JAR).

```powershell
cbomatic scan paykit-4.2.0.aar --supplier "Example Fintech Pvt Ltd" --bundle
```

You get the same files as for an app. Each bank file starts with "Scanned: a library (AAR or JAR), not a whole app. The
app that uses it needs its own CBOM."

Limits:

- The classes are read without their app. Signature, permissions and network settings belong to that app and are not checked.
- R8 has not run on them: what the app's build removes or changes is not seen.
- Maven dependencies are not included, unless the file bundles them.

To see your SDK as an app ships it: [docs/sdk-in-host.md](docs/sdk-in-host.md).

## Fill in what an app cannot show

Some fields cannot be read from an app, for example your company name or the date a key was created. Write them once in
a supplement file and pass it with every scan:

```powershell
Copy-Item "$env:LOCALAPPDATA\Programs\cbomatic\examples\supplement.example.yaml" supplement.yaml
```

Edit `supplement.yaml` ([all fields](docs/supplement.md)), then scan again. `--bundle` also makes one zip of the files
for the bank.

```powershell
cbomatic scan app-release.apk --supplement supplement.yaml --artefact-role pre-protection --bundle
```

## Use it in CI

The exit code is 0 when no check failed. This command also exits with 1 when there is a finding of severity HIGH or
CRITICAL, and it accepts low coverage:

```powershell
cbomatic scan app-release.apk --fail-on high --fail-on-coverage none
"Exit code: $LASTEXITCODE"
```

All codes: [docs/exit-codes.md](docs/exit-codes.md). All options: `cbomatic scan --help`.

## Documentation

| Page | Question it answers |
|---|---|
| [Start here](docs/start-here.md) | How do I do my first scan, step by step? |
| [Which file to scan](docs/which-file.md) | APK or AAB? Before or after the protector? |
| [Scanning an SDK](docs/sdk-in-host.md) | How do I make a CBOM for an SDK? |
| [Reading your results](docs/reading-results.md) | What do the statuses and coverage levels mean? |
| [Submitting to banks](docs/submitting-to-banks.md) | What do I send, and how often? |
| [Cover letter template](docs/cover-letter-template.md) | What do I write to the bank? |
| [Field mapping](docs/field-mapping.md) | Where does every CERT-In Table 9 field come from? |
| [The supplement file](docs/supplement.md) | How do I fill in what the app cannot show? |
| [Exit codes and messages](docs/exit-codes.md) | What does this code mean? |
| [FAQ for bank reviewers](docs/faq-bank-reviewers.md) | I received a CBOMatic CBOM. How do I read it? |
| [Security pack](docs/security-pack.md) | Is the tool safe to run on a confidential build? |
| [Architecture](docs/architecture.md) | How does it work inside, and which test proves each promise? |
| [Sample outputs](samples/README.md) | What do the results of a scan look like? |
| [Validation report](docs/validation/v0.1.md) | How well does it detect, and what does it miss? |
| [React Native validation](docs/validation/v0.2-react-native.md) | Which JavaScript calls does it find, what does it cost, and what was not tested? |

## Acceptable use

Scan only apps that you own or are authorised to assess: your own builds, or a supplier's app that your contract allows
you to check. If you find a problem in someone else's SDK or app, follow [SECURITY.md](SECURITY.md).

## Tell us

- **Questions and feedback:** [Discussions](../../discussions), or cbomatic@gmail.com.
- **Did a bank reject or question your CBOM?** Please open the [issue](../../issues) "A bank rejected my CBOM". This is the
  most useful feedback for us.
- **Did you submit a CBOM?** Tell us how it went: usage form "CBOM results" in [Discussions](../../discussions). It is
  voluntary: the tool itself never contacts anyone.
- **Never send or attach** app files, a CBOM or a report of a real app. A description is enough.

## For developers

Build and test with the Gradle wrapper and JDK 21: `.\gradlew.bat build` on Windows, `./gradlew build` on Linux.
Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).

**Antivirus:** the tests build files that look malicious on purpose (zip bombs, bad file names, broken app files) to
prove that the scanner handles them safely. They are harmless, but antivirus software may flag or delete them in the
`build` folders. The release zips do not contain these files.

## Licence and disclaimer

CBOMatic is licensed under the [Apache License 2.0](LICENSE). Notices: [NOTICE](NOTICE).

CBOMatic is an independent project. It is not affiliated with or endorsed by CERT-In, the State Bank of India, the
Reserve Bank of India or any other bank or authority. Field layouts follow the publicly available CERT-In guideline and
bank tender documents. The tool is an inventory aid, not an audit opinion or a certification.

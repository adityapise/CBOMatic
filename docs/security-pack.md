# Security pack

For security and IT teams that must decide whether CBOMatic may run on a confidential app. To report a problem, see
[SECURITY.md](../SECURITY.md).

## In short

| Question | Answer |
|---|---|
| Does the app leave the computer? | No. There is no upload and no network use |
| Telemetry, update check, crash upload? | None |
| Installation, admin rights, service, registry? | Unzip only. No admin rights, no service, no registry entries. The README adds one entry to the user PATH |
| Does it run code of the scanned app? | No. It only reads the file |
| Does it change the scanned file? | No |
| Which data stays on the disk? | The output folder. The temporary folder is deleted at the end |
| Licence and source | Apache-2.0, source code open |

## Data flow

```
 app file (APK, .apks, AAB, split APKs)      supplement.yaml, rule pack (optional)
        |  read only                                |  read only
        v                                           v
 +--------------------------------------------------------------+
 |  cbomatic (parent process)                                   |
 |    checks the input, starts one child process on this        |
 |    computer, watches its time and memory                     |
 |        |                                                     |
 |        v                                                     |
 |  child process: reads the app, applies the rules             |  <-->  private temporary folder
 |        built-in data only: rules, CA list, JSON schemas      |        (deleted at the end)
 +--------------------------------------------------------------+
        |
        v
 output folder:  submission/  (for the bank)     internal/  (for you)
```

Nothing else goes in or out, apart from the messages on the screen.

## No network

- The shipped code has no network calls. A test searches the source code of every shipped module for the network classes of
  Java and fails the build if one appears.
- All data is inside the release: rules, the list of CA certificates, and the CycloneDX schemas. The schema validator
  refuses to load anything from another place.
- Reports contain no scripts, no links and no remote images, so opening a report contacts nobody.

**Check it yourself:** run a scan with the network cable out or Wi-Fi off, or block `runtime\bin\java.exe` in the CBOMatic
folder with your firewall. The result is the same.

New rules and CA data come only with a new release. The tool prints warning `CBM-W005` when its data is old. It decides this
from the date, without asking a server.

## Temporary files

| Topic | Detail |
|---|---|
| Place | Windows: `%LOCALAPPDATA%\cbomatic\tmp`. Linux: the system's temp folder. Another place: `--temp-dir` |
| Access | One new folder with a random name per scan, open only to your user account. The tool checks the rights and stops with `CBM-E013` if it cannot set them |
| Content | Intermediate results, and unpacked inner archives larger than 64 MB. File names inside the app are never used as paths |
| End | Deleted when the scan ends, also after an error. If the computer loses power or the process is killed by force, the folder can stay; you can delete it |
| Antivirus | If antivirus removes a temporary file, the scan reports warning `CBM-W002` instead of hiding the gap |

The temporary folder can hold parts of the app. Use a local disk that is encrypted, as for the app itself.

## What is never in an output or log

- private keys and secret keys, also when they are hard-coded in the app
- passwords, passphrases, seeds and keystore passwords found in the app
- a hash of a secret that somebody could guess. Only a random-looking key gets a SHA-256 fingerprint
- absolute paths, your user name, or the name of the temporary folder
- raw error texts of the parsers, because they can contain app content

A private key is reported by its type, its size and the SHA-256 of its *public* key. The tool never tries passwords on a
keystore. Tests put known secrets into test apps and search every output for them.

**What is in the outputs:** names of algorithms, certificates, public keys, class names, file names inside the app, key
aliases, host names of pins, and findings. Treat both output folders as confidential. `scan.log` holds file names, hashes and
short cleaned excerpts.

## Hostile input

The tool treats every app file as untrusted.

- Limits for unpacked size, compression ratio, number of entries, nesting depth and key sizes. Sizes in a file header are
  checked before memory is reserved.
- No external entities in XML; no aliases or custom tags in YAML.
- The child process has a memory limit and a time limit (`--timeout`). If it fails, you still get a report that is clearly
  marked as partial.
- Text from the app is cleaned for each output. A cell that starts like a formula is made harmless in CSV files. HTML pages
  have a strict content security policy and no scripts.
- The parsers have fuzz tests: [fuzzing.md](fuzzing.md).

The tests create malicious-looking files for this. They are not in the release zips, but antivirus software may react to a
copy of the source code after a build. See [SECURITY.md](../SECURITY.md).

## Checking a release

**Checksum.** Every release has `SHA256SUMS.txt`. The README shows the check for Windows and Linux.

**Origin.** The release workflow on GitHub builds the zips and creates an attestation for them: a signed statement that names
the repository, the workflow and the source version. To check it you need the GitHub command-line tool and a network
connection, so do this on another computer if necessary. Replace `OWNER/REPOSITORY` with the repository from which you
downloaded the file:

```
gh attestation verify cbomatic-0.2.0-windows-x64.zip --repo OWNER/REPOSITORY
```

**No Windows code signature in v0.1.** `cbomatic.bat` and our `.jar` files have no Authenticode signature. If your company
allows only signed programs, your IT team must make an exception, for example by checksum. The full path is
`%LOCALAPPDATA%\Programs\cbomatic` if you followed the README.

## What is inside

| File in the zip | Content |
|---|---|
| `lib/` | CBOMatic and its libraries, each as its own unchanged file |
| `runtime/` | Eclipse Temurin Java runtime, reduced to the needed modules (not in the jvm zip) |
| `sbom/cbomatic-<version>.sbom.cdx.json` | the SBOM of CBOMatic itself, CycloneDX 1.7: every library in `lib/` with version, licence and SHA-256. The Java runtime is not in it |
| `THIRD-PARTY-NOTICES.txt` | all licences. Libraries and data: Apache-2.0, BSD, MIT, CDLA-Permissive. Java runtime: GPL-2.0 with the Classpath Exception (texts in `runtime/legal`) |

**Build.** Gradle checks the SHA-256 of every library it downloads. The build steps on GitHub are pinned to exact versions.

## What this page does not claim

CBOMatic has had no external penetration test yet. It is an inventory aid, not an audit opinion or a certification.

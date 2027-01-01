# Architecture

How CBOMatic works inside, and which test proves each promise. For security teams, bank reviewers and developers.

The short version: CBOMatic is a command-line program that runs on your computer. It reads one app file, never runs its
code, and writes a folder with the results. It has no server and makes no network calls.

## 1. The way of a scan

```mermaid
flowchart LR
    app["App file<br/>APK, .apks, AAB"] --> ingest["Read safely<br/>own zip reader, limits"]
    ingest --> analyzers["Analyzers<br/>code, keys, TLS, signing, native"]
    analyzers --> merge["Merge<br/>one entry per algorithm, key, certificate"]
    merge --> policy["Rules<br/>weak today? quantum risk?"]
    policy --> writers["Writers"]
    writers --> submission["submission/<br/>for the bank"]
    writers --> internal["internal/<br/>for you"]
```

1. **Read safely.** The file type is decided by its content, not by its name. Limits count the bytes that are really
   unpacked, so a false size in the file does not help an attacker.
2. **Analyze.** Each analyzer reads one kind of evidence and notes the place where it found it.
3. **Merge.** The same algorithm in forty places becomes one entry with its places. Its `bomRef` does not depend on the order
   of the scan.
4. **Apply the rules.** The rule pack is a data file with its own version, printed in the CBOM and the reports.
5. **Write.** All files come from the same inventory, so the CBOM, the CSV files and the reports agree.

### The analyzers

| Analyzer | What it reads |
|---|---|
| `DexAnalyzer` | Calls to cryptography in the Android code, and the values that reach them inside one method |
| `ManifestAnalyzer` | App manifest and app identity |
| `TlsAnalyzer` | Network security settings and certificate pins |
| `SigningAnalyzer` | How the app file is signed |
| `MaterialAnalyzer` | Certificates, keys and keystores inside files and strings |
| `StringResourceMaterialAnalyzer` | The same in string resources |
| `NativeAnalyzer` | Cryptographic libraries in native code, by name and known marks |
| `CoverageAnalyzer` | How much of the app's code could be read |
| `HermesAnalyzer` | React Native bytecode (Hermes): calls into known builds of crypto-js, node-forge and jsencrypt; which uses of them could not be followed; whether the bundle can be read |
| `LibraryAnalyzer` | AAR and JAR files |

## 2. Two processes, so that a broken app cannot hide results

```mermaid
flowchart TB
    parent["Parent process<br/>options, time limit, exit code"] -- "starts" --> child["Child process<br/>does the whole scan"]
    child -- "saves each finished part" --> spool[("Private temporary folder")]
    child -- "normal end" --> full["Complete result"]
    child -. "crash, no memory, time limit" .-> parent
    spool -. "finished parts" .-> partial["Partial result<br/>marked as incomplete, exit 4"]
    parent -. "writes" .-> partial
```

App files can be damaged or built to attack a scanner. The scan therefore runs in a child process. If it dies, the parent
writes what was finished, marks the CBOM with `cbomatic:scanComplete=false` and ends with exit code 4. A stopped scan never looks
like a clean one.

## 3. The modules

An arrow means "uses". Analyzers and outputs do not know each other or the engine: they share only the data model in `api`.

```mermaid
flowchart TB
    cli --> engine
    cli --> outputs
    cli --> analyzers
    cli --> api
    engine --> api
    engine --> proto
    analyzers --> api
    analyzers --> proto
    outputs --> api
```

| Module | Job |
|---|---|
| `cli` | Commands, options, exit codes |
| `engine` | Reading the file, both processes, merging, rules |
| `analyzers` | Finding the evidence |
| `outputs` | CycloneDX CBOM, CSV files, forms, reports |
| `api` | The shared data model |
| `proto` | Google's file formats for app bundles |

In React Native bytecode (Hermes) a scan reports the calls into known builds of crypto-js, node-forge and jsencrypt; if it finds one of them but cannot follow its calls, it says so. All other calls are not reported. The source code also has readers for iOS app archives, property lists and programs. They are work in progress, and no scan uses them yet.

## 4. From a trace to a finding

```mermaid
flowchart LR
    q1{"1. Is a weak use<br/>proven in one place?"} -- "yes" --> weak["Weak today<br/>with the place"]
    q1 -- "no" --> q2{"2. Could it<br/>be weak?"}
    q2 -- "yes" --> check["Check"]
    q2 -- "no" --> q3{"3. Are use and<br/>key size readable?"}
    q3 -- "no" --> nd["Not determined"]
    q3 -- "yes" --> fine["Fine today<br/>plan for quantum computers"]
```

This is the path of an RSA entry; the first question with an answer decides. A gap is shown as a gap. In addition, every scan has a coverage level: `FULL`, `REDUCED` or `MINIMAL`.
Unread Flutter or
.NET code lowers the level, and React Native code always gives at least `REDUCED`. Other native code does not.

## 5. Promises and their tests

These tests run before every release. You can read and run them yourself.

| Promise | How it is kept | Test |
|---|---|---|
| No network | A test fails if CBOMatic's own source uses Java's network classes | `ArchitectureTest` |
| No downloads during validation | The CBOM is checked against built-in schemas only | `CdxValidatorOfflineTest` |
| Secret keys stay out of the outputs | Known secrets are planted in a test app and then searched for in every default output and the log | `LeakCanaryTest` |
| A hostile app cannot inject text | Names from the app are cleaned before they reach the screen, CSV, HTML or Markdown | `HostileStringsEndToEndTest`, `SanitiserTest` |
| Damaged files end cleanly | Broken archives, keys and libraries are scanned on purpose | `HostileFixturesTest`, `ElfHostileTest`, `Asn1HostileTest` |
| A dead scan is marked | The test leaves parts of a scan missing and checks the partial result and its marks | `ParentFallbackTest` |
| The same input gives the same files | With `--reproducible`, two scans are compared byte by byte; only the log file `scan.log` may differ | `DeterminismDoubleRunTest` |
| Results do not change unnoticed | Whole result folders are compared with checked-in copies | `GoldenTest` |
| Modules stay separate | The arrows in section 3 are checked against the code | `ArchitectureTest`, `ArchitectureDocTest` |

There are also 24 [fuzz targets](fuzzing.md), which feed random and damaged data to the readers of untrusted bytes.

## 6. What it cannot see

- Values are followed inside one method and from static fields. A key size from another method or from a server is "not determined".
- Dart, JavaScript and .NET code is not analysed like Android code. Such apps get a lower coverage level. The one exception
  is calls into known builds of crypto-js, node-forge and jsencrypt in React Native bytecode.
- Native libraries are searched only for names and known marks. Unknown cryptography there is missed, even at `FULL`.
- Code that an app loads only while it runs is not in the file, so it is not in the inventory.
- The tool lists what is in the app. It does not prove that the app is secure.

More: [Security pack](security-pack.md), [Reading the results](reading-results.md), [Validation](validation/v0.1.md).

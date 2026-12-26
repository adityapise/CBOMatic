# M0-03: Do Clikt 5.2.1, kotlinx-serialization-json 1.13.0 and snakeyaml-engine 3.2 work with Kotlin 2.5.0?
Date: 2026-12-17   Agent session: M0-03   Appendix G items: E7

## Answer (one paragraph, yes/no first)

**Yes on Windows (JDK 17.0.12 and 21.0.7) and on Linux (WSL Ubuntu, Temurin 17.0.21.1). Every check gives the same result on both.**

All three libraries compile with Kotlin 2.5.0 (JDK 21 toolchain, `jvmTarget` 17, `-Xjdk-release=17`; class files are major version 61) and run unchanged on all three runtimes. No version changes are needed.

Four findings change the design text:
1. **Clikt: the full `clikt` artefact (owner decision 17 Dec 2026: coloured help).** It pulls Mordant 3.1.1 and JNA 5.19.1, 3.2 MB more than `clikt-core`.
   - On Windows, JDK 17/21, JNA unpacks its native DLL into a `jna-<n>` folder under `java.io.tmpdir` and deletes the DLL when the program exits. The empty folder stays and is reused.
   - On Temurin 25 (tested later in M0-04), Mordant **still uses JNA** and prints 4 `restricted method` warning lines unless the launcher passes `--enable-native-access=ALL-UNNAMED`. JDK 17 and 21 accept that flag, so every launcher can pass it.
   - The A.6 exit-code mapping works with `CliktCommand`, and also with `clikt-core`'s `CoreCliktCommand`, which was tested first.
2. **snakeyaml-engine `setMaxAliasesForCollections(0)` blocks aliases to collections only.** An alias to a scalar (`&x default` … `*x`) loads without error. The loader has to reject anchors itself.
3. **The 5 MB code-point limit does not count comments.** A 6 MB file that is almost all comment loads fine. The loader has to check the byte size before parsing.
4. **Duplicate keys** are rejected by `Load` (object construction) but not by `Composer` (node tree). Our loader works on the node tree, because that runs no tag constructors, so it checks duplicates itself.

With these checks, an alias, an unknown field, a custom tag, a duplicate key and an oversized file all fail with a clear `CBM-E011` message and exit 2.

## Method (commands run, inputs used with SHA-256, versions)

- Standalone build `spikes/e7-libs/` (not in the main settings): `./gradlew -p spikes/e7-libs installDist`.
  - Windows: `build/install/e7/bin/e7.bat <args>` with `JAVA_HOME` set to JDK 17 and then JDK 21.
  - Linux: the same install folder run from WSL Ubuntu (kernel 6.6.87.2-microsoft-standard-WSL2) with `build/install/e7/bin/e7` and Temurin 17 JRE 17.0.21.1+2. The JRE was unpacked into `~/jdks` with no `sudo`. Tarball SHA-256 `5a092a0bc21de4c3d855480edd7945be9cfe157b38cdb84dac280511893bb009`, equal to the checksum the Adoptium API publishes.
  - `JAVA_OPTS=-Djava.io.tmpdir=<fresh dir>` was set to see what JNA writes there.
- Versions: Kotlin 2.5.0 (`kotlin("jvm")` + `kotlin("plugin.serialization")`), Gradle 9.9.4, `com.github.ajalt.clikt:clikt:5.2.1` (first run: `clikt-core:5.2.1`), `org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0`, `org.snakeyaml:snakeyaml-engine:3.2`. A `-PnoJna` switch excludes JNA. Coloured help is shown with `E7_ANSI=truecolor`, which forces `Terminal(ansiLevel = TRUECOLOR)` when stdout is not a console; the help is wrapped at `Terminal(width = 100)`.
- **Clikt app**, 4 commands under `cbomatic`:
  - `scan <input> --format LIST --subject-packages LIST`, both repeatable and comma-separated, de-duplicated and sorted, with `md` as an alias. An unknown `--format` token throws `UsageError`.
  - `validate <file>`, `version`, and `yaml-probe <file>`, which compares plain `Load` with our loader.
  - Wiring follows A.6: `cmd.parse(args)` (never `main`). `PrintHelpMessage`, `PrintMessage` and `PrintCompletionMessage` print and exit 0, `ProgramResult` exits with its code, `UsageError` and `CliktError` exit 2 with `CBM-E012`, and any other `Throwable` exits 3 with `CBM-E000`.
- **YAML loader:**
  - `LoadSettings`: `maxAliasesForCollections=0`, `codePointLimit=5 MiB`, `allowDuplicateKeys=false`, `allowRecursiveKeys=false`.
  - It composes the node tree with `Composer(settings, ParserImpl(settings, StreamReader(settings, text)))`, so no constructors run, then converts the tree to `JsonElement`.
  - The converter rejects any anchor, any tag other than str/int/float/bool/null/map/seq, any non-scalar key and any duplicate key.
  - int is emitted as a JSON number. float is emitted as an unquoted literal with its source text, with no `Double` round trip.
- **Decoding:** `Json { ignoreUnknownKeys = false; explicitNulls = false }`. `decodeFromJsonElement(RulePack.serializer(), tree)`, then encode to JSON and decode again (round-trip equality).
- **Samples** in `spikes/e7-libs/samples/`:
  - `good.yaml`: an A.4 subset with flow maps, lists, `status_of_source` via `@SerialName`, and a `Map<String, Long>` params map.
  - `unknown-field.yaml`, `alias-collection.yaml`, `alias-scalar.yaml`, `custom-tag.yaml` (`!!java.io.File`), `custom-tag2.yaml` (`!evil`), `duplicate-key.yaml`, `float-version.yaml` (`version: 1.10`).
  - `too-big.yaml` (5 MiB string value) and `too-big-comment.yaml` (6 MiB comment), generated and git-ignored.
- Linux: done (above); the owner approved the JRE download on 17 Dec 2026.

## Evidence (output excerpts; primary-source links with file path + line + commit/tag)

```
$ e7 version                (JAVA_HOME=jdk-17, then jdk-21)
cbomatic 0.0.0-spike kotlin=2.5.0 java=17.0.12 os=Windows 11 classVersion=61   exit=0
cbomatic 0.0.0-spike kotlin=2.5.0 java=21.0.7  os=Windows 11 classVersion=61

$ e7 scan app.apk --format cdx,md --format csv --subject-packages com.a,com.b --subject-packages com.a
scan input=app.apk format=[cdx, csv, report-md] subjectPackages=[com.a, com.b]   exit=0
$ e7 scan app.apk --format cdx,bogus      CBM-E012 Error: unknown token 'bogus'          exit=2
$ e7 scan                                 CBM-E012 Error: missing argument <input>       exit=2
$ e7 scan app.apk --no-such-option        CBM-E012 Error: no such option --no-such-option exit=2
$ e7 bogus-cmd                            CBM-E012 Error: no such subcommand bogus-cmd   exit=2
$ e7 --version                            cbomatic version 0.0.0-spike                  exit=0
$ e7 scan --help                          (plain-text help, PlaintextHelpFormatter)      exit=0

$ e7 validate samples/good.yaml
ok pack=default rules=2 params={pbkdf2MinIterations=600000, pinExpiryWarnDays=90} roundTripEqual=true   exit=0
$ e7 validate samples/unknown-field.yaml   CBM-E011 JsonDecodingException: Encountered an unknown key 'severty' at path: $   exit=2
$ e7 validate samples/alias-collection.yaml CBM-E011 YamlEngineException: Number of aliases for non-scalar nodes exceeds the specified max=0   exit=2
$ e7 validate samples/alias-scalar.yaml    CBM-E011 YamlError: $.pack.id: anchors/aliases are not allowed (&x)   exit=2
$ e7 validate samples/custom-tag.yaml      CBM-E011 YamlError: $.pack: tag tag:yaml.org,2002:java.io.File is not allowed   exit=2
$ e7 validate samples/custom-tag2.yaml     CBM-E011 YamlError: $.pack: tag !evil is not allowed   exit=2
$ e7 validate samples/duplicate-key.yaml   CBM-E011 YamlError: $: duplicate key 'schemaVersion'   exit=2
$ e7 validate samples/float-version.yaml   CBM-E011 JsonDecodingException: String literal for value of key 'version' should be quoted at path: $.version   exit=2
$ e7 validate samples/too-big.yaml         CBM-E011 YamlEngineException: The incoming YAML document exceeds the limit: 5242880 code points.   exit=2
$ e7 validate samples/too-big-comment.yaml ok pack=big rules=0 ...   exit=0      <- comment bypasses the limit (finding 3)

What the library does alone (yaml-probe, plain Load with the same LoadSettings):
alias-scalar.yaml     plain Load : loaded LinkedHashMap                                  <- finding 2
duplicate-key.yaml    plain Load : DuplicateKeyException   / Composer path: no error      <- finding 4
custom-tag.yaml       plain Load : ConstructorException: could not determine a constructor for the tag ...java.io.File
too-big-comment.yaml  plain Load : loaded LinkedHashMap                                  <- finding 3
```

Runtime classpath (`build/install/e7/lib`):

| Variant | Jars | Size |
|---|---|---|
| `clikt` (full; **chosen**) | + `clikt-mordant`, `mordant-jvm`, `mordant-jvm-jna`, `mordant-jvm-ffm`, `mordant-jvm-graal-ffi`, `mordant-omnibus`, `colormath`, **`jna-5.19.1` (1.95 MB)** | 6.6 MB |
| `clikt-core` (first run) | `clikt-core-jvm` (file name `clikt-jvm-5.2.1.jar`, 1.3 MB, 0 Mordant classes), kotlin-stdlib, annotations-13.0, serialization core+json, snakeyaml-engine | 3.4 MB |

Dependency tree of the full artefact: `clikt:5.2.1 → mordant:3.1.1 → mordant-jvm-jna:3.1.1 → net.java.dev.jna:jna:5.19.1`.

Notes:
- **Clikt 5 API:** the 100-column width is set with `context { terminal = Terminal(width = 100) }`, which needs the import `com.github.ajalt.clikt.core.terminal` (the extension lives in `clikt-mordant`). `parse(args)` and `getFormattedHelp(e)` work unchanged on `CliktCommand`. With `clikt-core` (first run), the classes are `CoreCliktCommand` and `PlaintextHelpFormatter`, which has no width parameter.
- **Linux (WSL, Temurin 17.0.21.1):** the same 18 commands give the same output and exit codes as Windows, from `version ... os=Linux classVersion=61` to `too-big-comment.yaml ok`.
- **Coloured help** (`E7_ANSI=truecolor e7 scan --help | cat -v`): `^[[38;2;229;192;123mUsage:^[[39m cbomatic scan ^[[2m[<options>]^[[22m <input>`. Options are blue and metavars are yellow. Without a console and without `E7_ANSI`, Mordant prints plain text, so redirected output and logs stay clean.
- **JNA temp files** (Windows, JDK 17/21, `-Djava.io.tmpdir=<fresh>`): after the runs, `<fresh>/jna--1411064134/` exists and is empty. On Linux, nothing was left in the fresh tmpdir.
- **The `UsageError` text** from `getFormattedHelp(e)` ends with `Error: <message>`. The product should build the `CBM-E012` line from `e.formatMessage(...)` or the last line, with the `Error: ` prefix removed.
- **kotlinx strict mode rejects a YAML number where a String is expected** (`version: 1.10`). That is what we want, because `1.10` would otherwise silently become `1.1`. The message ("should be quoted") is clear enough for a pack author. Unquoted dates (`2027-04-16`) and dotted versions (`2027.04.0`) stay strings under the YAML 1.2 core schema, so the A.4 example needs no quotes.

## Impact on DESIGN (section and data file, proposed new text; or "none")

1. **Appendix B, CLI row** (coordinates unchanged: `com.github.ajalt.clikt:clikt` 5.2.1). Notes: "Kotlin 2.5.0 build checked on Windows and Linux (M0-03). Pulls Mordant 3.1.1 (coloured help) and JNA 5.19.1. On JDK 17–21, JNA unpacks its native library under `java.io.tmpdir` for the run; on the bundled JDK 25, Mordant uses FFM." List Mordant, colormath and JNA (dual LGPL-2.1-or-later / Apache-2.0 per its POM; used under Apache-2.0) in NOTICE and the tool SBOM.
2. **Appendix A.6, Clikt wiring:**
   - Keep "Clikt's help formatting stays, with `width = 100`". Add: "set with `context { terminal = Terminal(width = 100) }`. Colour only when stdout is a console (Mordant detection), never in files or `scan.log`."
   - Add: `CBM-E012` uses the `UsageError` message without Clikt's `Error: ` prefix.
   - Add to §11.4 / A.17: the launcher passes `--enable-native-access=ALL-UNNAMED` on JDK 24+, so FFM terminal detection runs without a warning. Check this on the jlink runtime in P01, because M0-03 had no JDK 25.
3. **Appendix A.4 "File and loading", §7.2, §11.3, Appendix B YAML row.** Replace "(aliases 0, 5 MB, no custom tags)" with:
   > The file's byte size is checked first (≤ 5 MiB, because comments do not count toward snakeyaml-engine's code-point limit). The text is then composed to a node tree with `LoadSettings` (max aliases for collections 0, code-point limit 5 MiB, no duplicate keys, no recursive keys), and the tree is converted to `JsonElement`. The converter rejects any anchor or alias (the library blocks only collection aliases), any tag other than the core str/int/float/bool/null/map/seq, any non-scalar key and any duplicate key. Floats keep their source text. Then the tree is decoded strictly (`ignoreUnknownKeys = false`).
4. **A.18 / fixtures:** the 9 YAML samples above become loader unit tests, plus a Jazzer target "YAML pack loader" (§10 item 13 list).
5. **Appendix G, E7 row:** "Answered 17 Dec 2026 (M0-03): yes on Windows (JDK 17/21) and Linux (Temurin 17); full `clikt` with Mordant colours; the YAML loader needs its own alias, size and duplicate-key checks (A.4)."

## Open points for the owner

Applied to DESIGN on 17 Dec 2026 (A.4, A.6, A.17 note, §10 #13, §11.3, App B CLI + YAML rows, App G E7). Decided 17 Dec 2026: (1) Linux run: go ahead (done with a Temurin 17 JRE in `~/jdks`, no `sudo`). (2) Full `clikt`, because the owner wants colours.

1. ~~JDK 25 check~~ **Done in M0-04** (17 Dec 2026): see `M0-04-E12-childjvm.md`, Q2 evidence.

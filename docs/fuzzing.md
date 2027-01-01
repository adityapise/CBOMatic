# Fuzz targets

Every parser that CBOMatic feeds with untrusted bytes has a [Jazzer](https://github.com/CodeIntelligenceTesting/jazzer)
target. Jazzer 0.30.0 (Apache-2.0) is a test dependency only; it is not shipped.

| Target | Module | Parser | May throw |
|---|---|---|---|
| `ZipFuzzTest` | `:engine` | zip reader | `IngestException`; per entry `ZipLimitException`, `ZipEntryCorruptException` |
| `IpaFuzzTest` | `:engine` | IPA reading | `IngestException` |
| `LibraryFuzzTest` | `:engine` | AAR and JAR reading | `IngestException`, `ZipLimitException`, `ZipEntryCorruptException` |
| `AlgFuzzTest` | `:engine` | algorithm grammar | nothing |
| `YamlFuzzTest` | `:engine` | YAML rule pack loader | `UsageException` (`CBM-E011`) |
| `AxmlFuzzTest` | `:analyzers` | binary XML and `resources.arsc` | `MalformedResourceException`, `ParseLimitException` |
| `PbFuzzTest` | `:analyzers` | protobuf manifest and `resources.pb` | the same two |
| `NscFuzzTest` | `:analyzers` | network security config | nothing |
| `Asn1FuzzTest` | `:analyzers` | keystore, PEM and DER sniffing, signer certificates | `BudgetExceeded` |
| `ElfFuzzTest` | `:analyzers` | ELF reader | `ElfMalformedException` |
| `MachoFuzzTest` | `:analyzers` | Mach-O reader (iOS) | nothing |
| `BinaryPlistFuzzTest` | `:analyzers` | binary property list and the Info.plist rules (iOS) | nothing |
| `XmlPlistFuzzTest` | `:analyzers` | XML property list and the Info.plist rules (iOS) | nothing |
| `MachoCryptoFuzzTest` | `:analyzers` | crypto calls of a Mach-O file (iOS) | nothing |
| `SigBlockFuzzTest` | `:analyzers` | APK Signing Block reader | `SigningBlockException` |
| `JsFuzzTest` | `:analyzers` | JavaScript unescaper | nothing |
| `KeyTextFuzzTest` | `:analyzers` | RSA keys written as JWK or XML | nothing |
| `HbcFuzzTest` | `:analyzers` | Hermes bytecode reader | `HbcException` |
| `HbcCodeFuzzTest` | `:analyzers` | Hermes disassembler | `HbcException` |
| `HbcLiteralsFuzzTest` | `:analyzers` | Hermes literals, frame sizes and exception handlers | `HbcException` |
| `HbcDataflowFuzzTest` | `:analyzers` | Hermes dataflow inside one function | `HbcException` |
| `HbcSoundnessFuzzTest` | `:analyzers` | the values that dataflow gives, against a run of the function | nothing |
| `HbcModulesFuzzTest` | `:analyzers` | Metro module graph of a Hermes file, and the crypto call rules on it | `HbcException` |
| `ClassFileNameFuzzTest` | `:analyzers` | class name of a Java class file | nothing |

## Normal tests (regression mode)

`./gradlew test` runs each target once per committed seed, on Windows and Linux. Only the fuzz targets:

    ./gradlew test --tests "*Fuzz*"

## Campaigns

Campaigns are started by hand and do not run in CI. Each target runs for five minutes
(`IpaFuzzTest`, `MachoFuzzTest`, `MachoCryptoFuzzTest` and `HbcModulesFuzzTest`: ten), in its own JVM.

    JAZZER_FUZZ=1 ./gradlew :analyzers:test --tests '*Fuzz*'

Without a shell that sets variables inline (PowerShell), use the Gradle property. It does the same:

    .\gradlew.bat :analyzers:test --tests "*ElfFuzzTest" -PjazzerFuzz

Add `--info` to see the libFuzzer progress lines. Linux is the reference platform. The corpus that Jazzer collects is
in `<module>/.cifuzz-corpus/`, which git ignores.

## Seeds and crashes

Seeds are in `<module>/src/test/resources/<package>/<Class>Inputs/<method>/`. `FuzzSeedsTest` in each module builds them
and checks that they are committed. To add one, add it there and run:

    ./gradlew :analyzers:test --tests "*FuzzSeedsTest" -PwriteFuzzSeeds

This writes missing seeds only; it never changes an existing file.

When a campaign finds a crash, Jazzer writes the input as `crash-<hash>` into the seed folder and the test fails. Fix the
parser, give the file a short name that says what is wrong with it, and commit both. If the input is easy to build in
code, add it to `FuzzSeedsTest` instead and delete the crash file. From then on the crash is a normal test.

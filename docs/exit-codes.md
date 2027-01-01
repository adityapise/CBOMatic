# Exit codes and messages

Every code is always shown together with its meaning. This page is the full list.

## Exit codes of `cbomatic scan`

| Exit | Label | Meaning | What to do | Outputs written? |
|---|---|---|---|---|
| 0 | OK | the scan finished and no check failed | - | yes |
| 1 | findings at or above your --fail-on level | the scan finished and found problems you asked to stop on | See the findings in the report. | yes |
| 2 | wrong input or option | the scan did not start | Read the message on the screen, correct it and run again. | no |
| 3 | internal error | the tool stopped before the results were complete | Run again; if it happens again, please report it. | see below |
| 4 | partial scan | some parts of the app were not scanned, so results are missing | See Coverage for the parts and the reason. | yes |
| 5 | coverage too low | the scanner could read too little of the app's code to trust the result | Results are incomplete; see Coverage. | yes |

**If several apply,** the first in this order wins: 3, 2, 4, 5, 1, 0. `internal/summary.json` lists all reasons.

**Exit 3 with outputs:** if every result was written and only `scan.log` or the `--bundle` zip failed, the results are
complete and stay. The message says so and names the missing file.

**Other commands:** `cbomatic validate` gives 0 for a valid file, 1 for an invalid one, and 2 if it cannot read the file.
`cbomatic policy` gives 0, or 2 if there is an error in its input.

## Settings for CI

| You want | Option |
|---|---|
| to stop on findings of severity HIGH or CRITICAL | `--fail-on high` (default: `none`) |
| never to stop because of coverage, for example for a Flutter app | `--fail-on-coverage none` |
| to stop also when coverage is REDUCED | `--fail-on-coverage reduced` (default: `minimal`) |
| to accept a partial scan | `--allow-partial` |

```powershell
cbomatic scan app-release.apk --fail-on high --fail-on-coverage none
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

For Flutter, React Native and .NET apps, exit 5 is expected: [reading-results.md](reading-results.md).

## Errors

An error stops the command.

| Code | Exit | Meaning | What to do |
|---|---|---|---|
| CBM-E000 | 3 | something went wrong inside the tool | Please report it with internal/scan.log (it contains no app content). |
| CBM-E001 | 2 | iOS apps are not supported | Pass an Android APK, .apks set or AAB. |
| CBM-E002 | 2 | this library cannot be scanned | Check the AAR or JAR, or scan your SDK inside a host app with --subject-packages (docs/sdk-in-host.md). |
| CBM-E003 | 2 | XAPK files cannot be scanned directly | Unzip and pass the APKs or the .apks set. |
| CBM-E004 | 2 | the app file is encrypted | Pass the unencrypted build. |
| CBM-E005 | 2 | the file is damaged or built in a way that Android would refuse to install | Check the build; --force-anomalous scans it anyway. |
| CBM-E006 | 2 | the output folder cannot be used | Use a new folder. |
| CBM-E007 | 2 | the input file is missing or cannot be read | Check the file name and the folder. |
| CBM-E008 | 2 | the file is not an Android app or library | Pass an APK, .apks set, AAB, AAR or JAR. |
| CBM-E009 | 2 | the supplement file has a mistake | Correct the file and run again. |
| CBM-E010 | 3 | an output file could not be written (often antivirus or OneDrive holding it) | Close programs using the folder and run again, or write to a local folder outside OneDrive. |
| CBM-E011 | 2 | the rule pack has a mistake | Correct the pack, or leave out --policy to use the built-in one. |
| CBM-E012 | 2 | an option or its value is not valid | See cbomatic scan --help. |
| CBM-E013 | 2 | the folder for temporary files cannot be created or protected | Use --temp-dir with a local folder you own. |
| CBM-E014 | 2 | this is not a JSON file, or it cannot be read | Pass a CBOM file such as cbom.cdx.json. |
| CBM-E015 | 2 | the rule pack has no rule with this ID | Run cbomatic policy list to see the IDs. |
| CBM-E016 | 2 | these APK files are not one installed app (one base APK; same package, versionCode and signer) | Pass base.apk and the split_*.apk files pulled together from one device. |

## Warnings

A warning does not stop the scan and does not change the exit code by itself.

| Code | Meaning | What to do |
|---|---|---|
| CBM-W001 | this is a debug build; SBI expects a release build | Scan the release build. |
| CBM-W002 | a temporary file was removed or locked (likely antivirus) | Exclude the temp folder from antivirus checks, or use --temp-dir. |
| CBM-W003 | not all of the app's code could be read, so this list is a lower bound | See the Coverage section. |
| CBM-W004 | this file is only one part of a split app | Pass the .apks set, the AAB, or the base APK together with its split APKs. |
| CBM-W005 | the tool's built-in data is out of date | Update the tool. |
| CBM-W006 | an entry in your supplement file matches nothing in this scan | Check its bomRef; READ-ME-FIRST.txt lists it. |
| CBM-W007 | parts of the split app are missing from the .apks set or split set | Pass the complete .apks set, or every split APK of the installed app. |
| CBM-W008 | Android would refuse this file; it was scanned because of --force-anomalous | Check the build. |
| CBM-W009 | a custom rule pack was used, so results are not comparable with the default pack | - |
| CBM-W010 | partial scan, so some results are missing | See the Coverage section. |
| CBM-W011 | the CBOM and reports are complete, but another file could not be written | Close programs using the folder and run again if you need the file. |
| CBM-W012 | an option for app scans was ignored for this library | Remove it for AAR and JAR files. |

For an AAR or JAR the exit codes are the same. The messages say "library" where they say "app" above, and no option or
output format is refused. Options that only make sense for an app are ignored with `CBM-W012`.

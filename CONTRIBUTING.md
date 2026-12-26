# Contributing

Thank you for your interest in CBOMatic.

## Code: not before version 1.0

We do not accept code from outside the project before version 1.0. Please do not open pull requests: we close them
without a review.

If we accept outside code later, contributors will first sign a contributor licence agreement (CLA). This page will then
say how.

The code is under the [Apache License 2.0](LICENSE). You may fork it under that licence.

## What helps now

| You have | Please do this |
|---|---|
| a bank that rejected or questioned a CBOM | open the [issue](../../issues) "A bank rejected my CBOM": what the reviewer asked for |
| a wrong or missing finding | open an [issue](../../issues): the rule ID, what the code does, and a few lines of code that show it |
| a new or changed form of a bank | tell us the public tender document and the page |
| a crash or a strange message | open an issue with the `CBM-` code, the version (`cbomatic version`) and your system |
| a security problem | follow [SECURITY.md](SECURITY.md); do not open an issue |

**Never attach** app files, CBOMs, reports or logs of a real app. Never name a company whose app has a weakness.

## Build and test

You need JDK 21. Use only the Gradle wrapper: `.\gradlew.bat build` on Windows, `./gradlew build` on Linux.

- The tests need no network. They build harmless files that antivirus software may flag; see [SECURITY.md](SECURITY.md).
- Fuzz tests: [docs/fuzzing.md](docs/fuzzing.md).
- `./gradlew :cli:distributionTest` tests the release zips and the PowerShell examples in the README. It needs a Temurin
  25 JDK, given with `-PjlinkJdk=<folder>`.

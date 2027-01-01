# Sample outputs

Real outputs of CBOMatic, so that you can see what you get before you install it. Start with `submission/submission.html`
in a folder: this is the page for the bank. `index.html` links to all files.

| Folder | What it shows |
|---|---|
| [demo-bank/](demo-bank/READ-ME-FIRST.txt) | The first scan of an app, with no extra input |
| [demo-bank-filled/](demo-bank-filled/READ-ME-FIRST.txt) | The same app, ready for the bank: with a supplement and a cover letter |
| [honest-coverage/](honest-coverage/READ-ME-FIRST.txt) | An app that CBOMatic can read only in part |
| [react-native/](react-native/READ-ME-FIRST.txt) | A React Native test app: some calls are read, most JavaScript is not |

Each folder has the files of one scan: `submission/` for the bank, `internal/` for your own team, and
`READ-ME-FIRST.txt`. Only `internal/scan.log`, the technical log, is left out, because it is different on every run.

## demo-bank

The app is the CBOMatic demo bank app (`fixtures/bin/demo-bank-r8-universal.apk`). It is a test app, not the app of a
bank. It has weak cryptography on purpose, for example a hard-coded key and a check that accepts every certificate. All
its keys and certificates are test values. It was built when CBOMatic was still called droidcbom, so its package name is
`dev.droidcbom.demobank`.

`READ-ME-FIRST.txt` lists the fields that a scan cannot fill. The next sample fills them.

```powershell
cbomatic scan demo-bank-r8-universal.apk --reproducible --as-of 2027-01-01
```

## demo-bank-filled

The same app, with two more files that a person wrote:

- [supplement.yaml](demo-bank-filled/supplement.yaml): the supplier, the licence, and a name, a state and dates for the
  keys. In the outputs these values are marked as declared.
- [cover-letter.md](demo-bank-filled/cover-letter.md): the cover letter template, filled in, with a plan for every serious
  finding.

The company, the bank and all plans are invented. Eight fields stay open. Six cannot be seen in an app file. Two are
dates of a key that belongs to a public certificate authority, so the vendor does not know them. An open field with a
reason is better than an invented value.

```powershell
cbomatic scan demo-bank-r8-universal.apk --supplement supplement.yaml --artefact-role shipped --reproducible --as-of 2027-01-01
```

## honest-coverage

The app is FluffyChat 2.11.6, a public open-source chat app from F-Droid. It is built with Flutter: its main code is
written in Dart, and CBOMatic does not analyse Dart. The tool says so. The coverage level is MINIMAL, the exit code
is 5, and the coverage box at the top of `submission.html` is red. **The list is a lower bound.** It shows what the
Android code, the native libraries, the settings and the signature show, and no more.

This sample is about the limits of CBOMatic. It is not a review of FluffyChat, and the FluffyChat project has nothing to
do with it. The app itself is not in this repository. Its download address, SHA-256 and licence are in
`corpus/fdroid.csv`.

```powershell
cbomatic scan chat.fluffy.fluffychat_3580.apk --reproducible --as-of 2027-01-01
```

## react-native

Our own test app (`fixtures/demo-react-native/`), not the app of a company. Its JavaScript bundle was made by the real
build tools, Metro and the Hermes compiler. There is no React Native runtime inside, so the app does not run React Native.
It is weak on purpose. Of the JavaScript code, only calls into known builds of crypto-js, node-forge and jsencrypt in
Hermes bytecode are analysed. All other JavaScript is not analysed. The coverage level is MINIMAL and the exit code is 5.
**The list is a lower bound.**

```powershell
cbomatic scan demo-react-native.apk --reproducible --as-of 2027-01-01
```

## Making the samples again

```powershell
pwsh samples/regenerate.ps1 -CorpusCache <folder with the F-Droid apps>
```

On Linux: `bash samples/regenerate.sh --corpus-cache <folder>`. `corpus/fetch.ps1` and `corpus/fetch.sh` download the
F-Droid apps. The scripts replace only the scan outputs. The README, the index page, the supplement and the cover letter
are written by hand. Then run `.\gradlew.bat :cli:test --tests "*SamplesTest*"`: it fails when a sample is out of date, or
when the cover letter does not match its scan.

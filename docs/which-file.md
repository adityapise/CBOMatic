# Which file to scan

**Short answer:** scan your **release build without the third-party protector**: shrunk with R8 as usual, but not yet
protected. Say so with `--artefact-role pre-protection`.

| Your situation | Scan this | `--artefact-role` |
|---|---|---|
| No protector, you upload an AAB to Google Play | the AAB you upload | `pre-play` |
| No protector, you deliver an APK | that APK | `shipped` |
| The protector runs inside your Gradle build (for example DexGuard) | an extra `cbomRelease` build without it (below) | `pre-protection` |
| The protector runs on the finished file (for example Appdome or Promon) | the file that you give to the protector | `pre-protection` |
| The bank wants a scan of exactly what users install | the signed universal APK from Play, or the installed split APKs (below) | `shipped` |
| You supply an SDK, not an app | your AAR or JAR; also a small host app with your SDK: [sdk-in-host.md](sdk-in-host.md) | - |

The role is your statement. CBOMatic does not check it. It is printed in the CBOM, the CSV files, `submission.html` and
the report, so that the bank knows which build the list describes. The default is `unknown`.

## Why not the protected file?

A protector encrypts or hides code. CBOMatic cannot read hidden code and does not try to break the protection. It
detects this and lowers the coverage level to REDUCED or MINIMAL, and the list is then only a lower bound. The same
release before protection gives a much better list.

If the bank asks for both, scan both files and send two CBOMs, each with its own role.

## Protector inside the Gradle build: a `cbomRelease` build type

Add a build type that is a copy of `release`, and leave the protector switched off for it:

```kotlin
android {
    buildTypes {
        create("cbomRelease") {
            initWith(getByName("release"))   // same signing, same R8 rules, not debuggable
            matchingFallbacks += "release"   // library modules use their release build
            isMinifyEnabled = true           // R8 on, also if the protector normally replaces it
        }
    }
}
```

This part is a sketch: every protector has its own settings, so read its manual.

1. In the protector's Gradle settings, add **no** configuration for `cbomRelease`, or switch it off for this build type.
2. If the protector replaces R8 in `release`, add `proguardFiles(...)` with your normal R8 rules to `cbomRelease`.
3. Build it: `.\gradlew.bat :app:assembleCbomRelease`. The APK is below `app\build\outputs\apk\cbomRelease\`. With
   product flavours the task has the flavour in its name.
4. Scan it:

```powershell
cbomatic scan app\build\outputs\apk\cbomRelease\app-cbomRelease.apk --artefact-role pre-protection
```

Build `cbomRelease` from the **same commit and version** as the release that ships. Do not give this APK to users.

## Protector on the finished file

Some protectors take a finished APK or AAB and return a protected one. Keep the file that goes in, and scan it with
`--artefact-role pre-protection`. You need no extra build type.

## APK or AAB?

Both work. An AAB contains all modules and all device types, so it is the most complete input. Two differences:

- **Signer.** An AAB is signed with your upload key. The key that signs the installed app belongs to Play App Signing and
  is not in the file. Take the SHA-256 of the app-signing certificate from the Play Console and pass it with
  `--app-signing-cert-sha256`, or put it in the [supplement](supplement.md). It is then marked as declared.
- **File hash.** The CBOM holds the SHA-256 of the scanned file. The hash of an AAB is not the hash of the APK on a phone.

## What Google Play delivers

**Signed universal APK.** In the Play Console, open the App bundle explorer, choose the version, and download the signed
universal APK. It has the final signature. Scan it with `--artefact-role shipped`.

**Installed split APKs.** An app installed from Play is usually a `base.apk` with several `split_*.apk` files. A scan of
`base.apk` alone misses the native libraries and gives MINIMAL coverage and warning `CBM-W004`. Put all files of one
device into one folder and scan the folder:

```powershell
cbomatic scan .\installed-app --artefact-role shipped
```

**`.apks` set** made with bundletool: scan the `.apks` file directly.

## What not to scan

- **A debug build.** You get warning `CBM-W001`. It has other code and another signer than your release.
- **An app that is not yours** and that you are not authorised to assess.
- XAPK and iOS files: not possible. The message says what to do instead ([exit-codes.md](exit-codes.md)).

**A library of your own** (`.aar` or `.jar`) can be scanned directly. (New in version 0.2.) It gets the same files as an app, each marked as a
library's. The app that uses the library needs its own CBOM.

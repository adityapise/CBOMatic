# zoo-flutter (built by hand, owner TODO O13)

A plain Flutter app. Its main code is Dart (`libapp.so`), which CBOMatic does not analyse, so the expected coverage is
**MINIMAL** with the cross-platform message (DESIGN §5.7, §10 #4 c). The Flutter SDK is not in CI and `regenerate.sh`
does not build this file; it only keeps `bin/zoo-flutter.apk` and adds it to `fixtures.lock`. Until the file is added,
no test covers it.

## Recipe

Needs the Flutter SDK (first built with 3.50.4 stable), the Android SDK with build-tools 36.0.0, and JDK 21. Work in a
folder outside this repository. `<repo>` is the path of this repository.

1. Create the sample app and change nothing in the Dart code:

   ```
   flutter create --org dev.droidcbom --platforms android zoo_flutter
   ```

2. In `zoo_flutter/android/app/build.gradle.kts`, inside `android { }`, add the line below. It compresses the native
   libraries in the APK (about 14 MB becomes about 7 MB).

   ```
   packaging { jniLibs { useLegacyPackaging = true } }
   ```

3. Build for one ABI:

   ```
   cd zoo_flutter
   flutter build apk --release --target-platform android-arm64
   ```

4. Sign the result again with the zoo test key, because Flutter signs with the debug key of your PC:

   ```
   <sdk>/build-tools/36.0.0/apksigner sign --ks <repo>/fixtures/keys/zoo-release.p12 --ks-type PKCS12 --ks-key-alias zoo-release --ks-pass pass:zoo-test-only --out <repo>/fixtures/bin/zoo-flutter.apk build/app/outputs/flutter-apk/app-release.apk
   ```

   Delete `zoo-flutter.apk.idsig` if apksigner writes one. The APK may have at most 10 MB.

5. Save the text below as `fixtures/expected/zoo-flutter.apk.expected.yaml`. Step 6 fills in the hash.

   ```yaml
   # Ground truth for zoo-flutter.apk (DESIGN A.11, §10 #4 c). Flutter <version>, built by hand: ../zoo-flutter/README.md.
   schemaVersion: 1
   artefact: zoo-flutter.apk
   sha256: 0000000000000000000000000000000000000000000000000000000000000000
   expect: []
   allowExtraAssets: ["*"]
   coverage: { level: MINIMAL }
   ```

6. Run `bash fixtures/regenerate.sh`. It checks the size and writes the lock and the hash.

7. In `ProtectedZooTest`, add this line to `Fixture`, then run the test. If the signals differ, look at why before you
   change the line.

   ```kotlin
   FLUTTER("zoo-flutter.apk", CoverageLevel.MINIMAL, setOf("FRAMEWORK-FLUTTER", "CODE-SHARE")),
   ```

8. Scan the file once and read the output:

   ```
   cbomatic scan fixtures/bin/zoo-flutter.apk -o out
   ```

   Exit code 5 is right for MINIMAL. `out/READ-ME-FIRST.txt` and warning `CBM-W003` must start with "Flutter app: Dart
   code is not analysed by CBOMatic".

9. Add the Flutter version and its licence (BSD-3-Clause) to `../THIRD-PARTY.md`: the engine is inside the APK.

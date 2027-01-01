# Scanning an SDK

## Scan the library file directly

New in version 0.2.

```powershell
cbomatic scan paykit-4.2.0.aar --supplier "Example Fintech Pvt Ltd"
```

AAR and JAR files give the same files as an app: CBOM, CSV files, `submission.html` and reports. Each bank file says that a
library was scanned. Limits:

- The classes are read without their app. Signature, permissions and network settings are not checked.
- R8 has not run: what the app's build removes, merges or renames is not seen.
- Maven dependencies are not included, unless the file bundles them (for example in `libs/`).

The name and version come from `--subject-name` and `--subject-version`, else from the file's Maven data or manifest. If
nothing states a version, the files say that you must declare it.

## Scan it inside a host app: the merged, shrunk result

To see your SDK as an app ships it (merged with its dependencies, after R8, with the app's settings), put it into a small
host app and scan the app. The options `--subject-...` make the SDK, not the app, the subject of the CBOM.

## 1. Make the host app

An empty app without any code of its own is enough. Three files:

`settings.gradle.kts`

```kotlin
pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}
dependencyResolutionManagement {
    repositories { google(); mavenCentral() }   // add your own Maven repository here
}
rootProject.name = "sdk-host"
include(":app")
```

`app/build.gradle.kts`

```kotlin
plugins {
    id("com.android.application") version "9.5.3"   // use the version that your SDK is built with
}

android {
    namespace = "com.example.sdkhost"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.example.sdkhost"
        minSdk = 24                                 // the minSdk of your SDK
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }
    buildTypes {
        release {
            isMinifyEnabled = false                 // keeps every class and every package name of the SDK
        }
    }
}

dependencies {
    implementation("com.example.paykit:paykit:4.2.0")
    // Or a local file. Then also add the libraries that the SDK needs, because an AAR file does not name them:
    // implementation(files("libs/paykit-4.2.0.aar"))
}
```

`app/src/main/AndroidManifest.xml`

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="SDK host" />
</manifest>
```

Why `isMinifyEnabled = false`? R8 removes code that nothing calls and renames packages. An empty host app calls nothing,
so R8 would remove your whole SDK. If you ship the SDK already obfuscated, that is fine; only its package names must stay.

Build it with `.\gradlew.bat :app:assembleRelease`. The result, `app-release-unsigned.apk`, needs no signature for a
scan.

## 2. Scan it

```powershell
cbomatic scan app\build\outputs\apk\release\app-release-unsigned.apk `
  --subject-packages com.example.paykit `
  --subject-only `
  --subject-name "PayKit" --subject-version "4.2.0" `
  --supplier "Example Fintech Pvt Ltd"
```

| Option | What it does |
|---|---|
| `--subject-packages` | The package prefixes of your SDK. For several prefixes, repeat the option or use a quoted list: `'com.example.paykit,com.example.core'` |
| `--subject-only` | Leaves out what is used only outside these packages, for example by the host app or by other libraries |
| `--subject-name`, `--subject-version` | Name and version of the SDK in the CBOM and in Table 8 |

### `--subject-only` keeps findings in the SDK's classes only

CBOMatic knows from the package name that a **class** belongs to your SDK. It cannot know this for a **file**. So
`--subject-only` also leaves out, even if they come from your SDK:

- certificates, keys and JavaScript in `assets/` or `res/`
- strings in native libraries (`.so` files)
- the network security config and its pins

Therefore scan twice, once with and once without `--subject-only`, and compare. The host app is empty, so what appears
only in the second scan comes from your SDK, from its libraries or from Android itself. **If your SDK has such files,
send the CBOM without `--subject-only`.**

## 3. Check the result

- In `internal/report.html`, the owner of your findings must be `SDK_UNDER_ANALYSIS`. If nothing has this owner, the
  prefix is wrong or the SDK's packages were renamed.
- The outputs say "SDK scanned inside a host app; code paths the host does not include are not analysed." They also
  record the name and the SHA-256 of the host app file.
- The artefact SHA-256 in the CBOM is the hash of the **host app**, not of your AAR. Write the SHA-256 of the AAR into the
  [cover letter](cover-letter-template.md).

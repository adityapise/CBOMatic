# demo-react-native

Our own small test app for the React Native part of CBOMatic. **It is no real React Native app: there is no React Native
runtime inside, and the app never runs the bundle.** The bundle comes from the real build tools. The code in it is weak
on purpose. Never ship it.

## Parts

| File | What it is |
|---|---|
| `demo-react-native.apk` | The result of `build.sh`, committed |
| `src/`, `AndroidManifest.xml` | One activity with one AES-GCM encryption through the Android Keystore (Apache-2.0) |
| `index.android.bundle` | Hermes bytecode 96, committed |
| `package-lock.json` | The lock file of the Metro build |
| `licences/` | Licence texts of the third-party code in the bundle |
| `EXPECTED.md` | What a scan has to report, written before the first scan |

## The bundle

Its JavaScript is the file `default_4.2.0_1.4.0_3.5.4.js` of the Metro build
`analyzers/src/test/resources/js-libraries/metro/build.sh` (our own app modules there, Apache-2.0), made with Metro
0.81.5, `@react-native/babel-preset` 0.76.9, `@babel/core` 7.26.10, inline requires, crypto-js 4.2.0, node-forge 1.4.0 and
jsencrypt 3.5.4. SHA-256 of that JavaScript file: `7e59c410a1c98698bbe6c15ca2f127cee4b3d57311b4c89d29f30eca29996e35`
(not committed).

Compiled with `hermesc` of the npm package 0.17.0 (SHA-256 in `analyzers/src/test/resources/hbc/hermes.lock`):
`hermesc -emit-binary -O -g0 -out index.android.bundle index.android.bundle.js`.

The constant keys, the bare `sha256(x)` with a constant and the library kept in an object are not in this bundle: it is
the build of the test app of the library calls, which was made before this folder.

## Licences

The bundle holds code of crypto-js (MIT), node-forge (used under BSD-3-Clause, not GPL), jsencrypt (MIT; in it jsbn,
the ASN.1 decoder of Lapo Luchini, parts of jsrsasign and a SHA-256 under BSD), Metro and React Native polyfills (MIT),
Babel helpers (MIT), and the `process` shim and webpack runtime that jsencrypt's development build carries (MIT). See `licences/` and
`../THIRD-PARTY.md`.

# The library string groups against the real packages

In a readable Hermes file `js-markers.yaml` names a library with `strings` only when every string of one group is a
whole entry of the string table. `prove.py` compiles the real npm packages with the pinned compilers (see
`../hbc/README.md`) and checks which libraries each one names. It reads the groups from the yaml file. `results.txt` is
its last output.

Run it again after a change to a group or a compiler (Windows only, it runs `hermesc.exe`):
`python -I prove.py <folder with the .tgz files> <folder with the compiler packages> <new, empty work folder> <folder with unpacked packages> <out folder of metro/build.sh>`

The packages and the compiled files are not committed. The `.tgz` files are checked against their SHA-256. The
other packages (jsencrypt 3.3.2, jsrsasign, elliptic, bcryptjs, js-sha256) were read from unpacked copies (`<name>-<version>/package/`) that were not checked against the registry;
`results.txt` gives a SHA-256 over their `.js` files. A package that is not there is reported as not proven.

Limits seen:

- `jsencrypt/bin/jsencrypt.js` is a webpack development build that keeps its modules in `eval` strings. `main` points to
  it in 3.2.1 and 3.3.2. Only its module ids are in the string table, and one group is made of them.
- jsencrypt carries part of jsrsasign. A readable file is not named as jsrsasign for it (its group also wants
  `MessageDigest`), but a plain JavaScript or unreadable bundle still is, through `KJUR`. Known limit.
- jsrsasign 10.8.6 carries crypto-js, so it is named as both.
- elliptic 6.5.4, bcryptjs 2.4.3 and js-sha256 0.9.0 contain none of their markers: they are never found.
- A group shows that the library's code is in the file, not that the app calls it.
- The script's Metro wrapper is not Metro: it rewrites relative `require`s and jsencrypt's `import` and `export` lines.

## Calls into the libraries (board item H07)

`app/` holds our own app modules, written by hand the way Babel writes them. `prove.py` puts them in one bundle with the
real library (`out/<version>/app-*.hbc`), and all library files in another (`library-files.hbc`). The last argument of each
call is its expected answer: `T` a call into the library, `N` one that is not. `HbcLibraryCallsTest` reads them from
`src/test/resources/tmp-try` (`<version>/*.hbc` and the `.txt` lists; never commit that folder) and writes `out.txt` there.
Without the folder it is skipped. It also makes `cbomatic/hermes/library-files.txt` (as `library-files-new.txt`) and fails
if the committed one is another.

`own/` holds a small library of our own, compiled by `prove.py` and committed: `HbcLibrariesTest` always runs.

`metro/build.sh` makes real bundles: Metro 0.81.5 with `@react-native/babel-preset` 0.76.9 and `@babel/core` 7.26.10, with
React Native's own setting (inline requires) and without them, for nine sets of versions. It runs on Linux and downloads from
npm, and what it makes is not committed. Our wrapper is not enough for this: Babel moves `require` to where it is used, renames
`let` variables and gives functions names, so nearly all files of node-forge and jsencrypt are other code than in the package.

Result of 31 Dec 2026. It is the same in 96, 98 and 99; no call was named wrongly:

| Bundle | Found |
|---|---|
| Real Metro, crypto-js 4.1.1 and 4.2.0, node-forge 1.3.3 to 1.6.0, jsencrypt 3.3.2 and 3.5.4 | 24 of 24 |
| Real Metro, crypto-js 3.3.0, node-forge 1.3.1, jsencrypt 3.2.1 | 21 of 21 (3 more would throw: 3.2.1 has no named export) |
| Our wrapper: lookalikes, 15 calls to refuse | 0 of 1 |
| Our wrapper: library changed by the app, 4 calls to refuse | 2 of 2 |

What the report says about these 24 calls of the real Metro, by `HbcLibraryCallsTest` (it writes `report.txt`): 20 are findings;
`md.sha256.create` of node-forge is one of the uses that the note counts; two `new JSEncrypt` and one `setPublicKey` say nothing
by themselves, and `encrypt` on the same object is a finding. All have the confidence MEDIUM, because `metro/one-file.js`
returns the libraries as a whole: other code may change them.

A file is recognised only if all its code is the same: crypto-js 3.3.0, 4.1.1 and 4.2.0, node-forge 1.3.1, 1.3.3, 1.4.0, 1.4.2
to 1.4.5, 1.5.0 and 1.6.0, jsencrypt 3.2.1, 3.3.2 and 3.5.4, as this one preset writes them and compiled with `-O` by the three
pinned compilers. **Another React Native preset, another Babel or another compiler can write other code.** Then calls can be
missing, and the report has the note `HERMES-NOT-FOLLOWED`; `HbcLibraryCallsTest` checks that no missed call is without it.

`import * as X` and `import X, {Y}` need Babel's helper `_interopRequireWildcard`, which is known by all its instructions
(`HbcImportHelpers`), as Babel 7.26.10 writes it. With another helper these calls are not followed, and the note says so.

`app/rules.js` has the calls for the rules, `own/small.js` small libraries with the names of the real ones; the expected
findings are in `HbcCallRulesTest`.

No finding, but counted in the note: bare calls such as `pbkdf2(p, s)` (a bare hash or HMAC of crypto-js is a finding); a library
that is stored in an object or returned (`own/uses.js`); a JSEncrypt object used in another function; SHA3, RabbitLegacy and
EvpKDF of crypto-js; the hashes of node-forge. A name that is known only when the app runs
(`CryptoJS[name].encrypt(...)`) gives no finding, but the note counts it. Keys and options held in variables of the module are not determined.

The import helpers in `app/helpers.js`, `app/rules.js` and `own/attacks.js` are Babel's (MIT, `LICENSE-babel.txt`).

## What it costs in a large app (board item H09)

`measure.py` adds the modules of one of our Metro builds to another JavaScript bundle (or the one in an APK), compiles it
with and without them for 96, 98 and 99, scans each three times and runs `HbcMeasure` (test classes), which prints the
steps that the limits count. It writes `numbers.md`: numbers and CBOMatic's note texts, no code or strings of a bundle.
The options are in its first lines. `--prepare-only` stops before the scans and needs no CBOMatic program:

    python -I measure.py --bundle <metro>/default_4.2.0_1.4.0_3.5.4.js --libraries <the same file> --repeat 33 \
        --compilers <folder with the compiler packages> --host zoo-java-debug.apk --work <new folder> --prepare-only

`--repeat 33` makes about 3,800 modules of our own code: the rehearsal and the stress case.

With a build that is not known (`HbcLibraryCallsTest`, the list without the files as Metro writes them) no call is named
wrongly, and each is a finding or its library is in a note; the counts are in `tmp-try/unknown.txt`.

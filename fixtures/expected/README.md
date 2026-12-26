# expected.yaml: format used by the zoo test (DESIGN A.11 plus the extensions below)

A.11 defines `schemaVersion`, `artefact`, `sha256`, `expect` entries with `case`, `asset` (`type` + `name`), `fields`,
`usage`, `owner`, `minConfidence`, `status`, `quantumStatus`, `rules`, `symbol`, the `absent` assertion,
`knownMisses`, `allowExtraAssets` and `coverage`. The T01 files also use the keys below; **T02 implements them**
(owner decision 2026-12-18). Every key that is absent from an entry is not checked.

| Key | Where | Meaning for the zoo test |
|---|---|---|
| `asset.name: "<runtime>"` | ALGORITHM | The sink argument is runtime-determined (no constant reached it). Matches the runtime asset of the sink named by `fields.primitive`. |
| `asset.name: "<platform-default>"` | ALGORITHM | The API takes no algorithm argument (e.g. `new SecureRandom(seed)`). |
| PIN `asset.name` | PIN | The base64 pin hash (case kept); A.2 display names (`sha256-pin`) are not unique. |
| CERTIFICATE / KEY / SECRET_KEY / KEY_TEMPLATE `asset.name` | | Subject CN / `<ALG>-<bits>-public-key` / `<alg>-<bits>-bit-hardcoded-key` / Keystore alias (A.2 display names). |
| `fields.<f>` used for matching | all | When `type` + `name` match several assets (PROTOCOL `TLS`, `"<runtime>"`), the listed fields are part of the match. |
| `fields.flags` | ALGORITHM | These flags must be present (others may be). |
| `fields.keySize: runtime` | ALGORITHM | The key size is runtime-determined. |
| `usage: [A, B]` | all | The asset has occurrences of every listed usage. |
| `ruleSeverity: { <ruleId>: <SEVERITY> }` | all | That rule hit on the asset has exactly this severity (e.g. §10 #5: cache-key MD5 is INFO). |
| `rules: []` | all | The asset has no rule hit (e.g. a key template whose status is inherited). |
| `sameAssetAs: <case>` | all | Same asset as the full entry of `<case>` (same identity). Only the keys listed here are checked; the asset counts as matched once. |
| `occurrences: { min, in }` | all | At least `min` occurrences, with locations in each listed DEX file. |
| `finding: <ruleId>` | PROTOCOL | That code finding (`cbomatic:finding:<ruleId>`) is on the asset; with `symbol` (debug only) its occurrence evidence names that class. |
| `absent: { rule, symbol }` | — | No hit of `rule` whose evidence names `symbol` (checked on debug artefacts only; R8 renames the class). |
| `absent: { rule, asset }` | — | The given asset has no hit of `rule`. |
| `absent: { rule }` | — | No hit of `rule` anywhere in the artefact. `UNKNOWN_SIGNING_BLOCK` stands for the unknown signing blocks of `findings.csv`. |
| `absentRules: [..]` | all | The matched asset has none of these rule hits (used where `rules` is not asserted). |
| `componentNote: { rule, component }` | — | A component note with that rule on that component kind. |
| `component: { kind, name, version, detectedBy }` | — | A component with that kind and name (version when given). |
| `note` | all | Comment for humans; not checked. |

`knownMisses[].field: asset` means the whole expected asset is missing in v0.1. What v0.1 reports instead is a second
entry of the same case: `name: "<runtime>"` when no constant reaches the sink, or a `<case>-v01` entry (FIX04) when
the asset is found with less detail, e.g. `AES-GCM` with `keySize: runtime` for the ground truth `AES-128-GCM`. The
ground-truth entry is never removed or weakened. Under R8, a getter or wrapper may be inlined so a known miss can
start to pass; then move it to `expect` for that artefact only (A.11 rule). The cause of every known miss and every
corrected expectation is in the table in `../README.md`.

## Rule decisions these files assume

Owner, 2026-12-18, with the FIX04 corrections of 23 Dec 2026 (the policy pack and A.4 decide; these files follow them):

- Quantum status (§7.1, §7.3): it comes only from QV-, PQC-, HYB- and `-OK` rules (`SYM-OK`, `HASH-OK`, `MAC-OK`,
  `RNG-OK`). An asset with none of them (SHA-1, MD5, SHA-224, PBKDF2-SHA-1, PBE, Blowfish, 3DES, every SECRET_KEY) is
  `UNKNOWN`. FIX04 corrected the T01 files, which assumed an engine default of QUANTUM_RESISTANT.
- `SYM-OK` also hits AES-ECB: the key is quantum resistant, the mode weakness is in `status` (owner 20 Dec 2026).
- `RNG-OK` (INFO rule, QR, owner none): `{primitive: drbg, base: [SHA1PRNG, DRBG, NATIVEPRNG, <platform-default>]}`.
  `new SecureRandom(seed)` reports the raw name `platform-default` (FIX04), so it gets `RNG-OK` too.
- `WEAK-DES` also matches PBE with DES: `{any: [{base: DES}, {base: PBE, raw: {glob: "*AndDES"}}]}` (in the pack
  since FIX04).
- Code findings (`FIND-TRUST-ALL`, `FIND-HOSTNAME-ALL`) attach to the stack's platform-default protocol asset
  (`proto|tls|<stack>|platform-default|platform-default`, created if absent); NSC settings without explicit versions
  configure the same asset, so it is one "platform TLS" asset per app (zoo: the 055 entry; 045/047/050 use `sameAssetAs`).
- `RBI-CYB-140` is an annotation (A.4): it adds a regulatory source to other hits and makes no hit of its own, so it is
  never listed in `rules` (FIX04; the T01 files listed it).

## When the zoo test runs (owner decision for T02: option b)

T02 built the zoo test tagged `zoo` and kept it out of `check`. Since T05b it runs real scans, by hand with
`./gradlew :cli:zooTest`. Since FIX04 (23 Dec 2026) every file passes. The task prints the per-field recall
(`build/reports/zoo/recall-summary.txt`, rows in `recall.csv`); known misses count as not found there. Moving the zoo
test into `check` is an owner decision. `ProtectedZooTest` checks the T05b files in every `test`.

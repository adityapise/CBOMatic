# M0-05: JSON-schema validator: networknt 3.0.9 or dev.harrel 1.9.1?
Date: 2026-12-17   Agent session: M0-05   Appendix G items: E13

## Answer (one paragraph, yes/no first)

**Recommendation: keep `com.networknt:json-schema-validator` 3.0.9** (as in Appendix B), in a "slim" form: exclude the YAML module and snakeyaml-engine, and add `slf4j-nop`.

Both libraries validate CycloneDX 1.7 fully offline against the four bundled 1.7.2 schemas, with a schema map and a loader that throws on any other IRI. Both prove that the loader throws. But only networknt asserts `date-time` correctly in every case:
- dev.harrel accepts `2027-04-16T09:30:00`, which has no time-zone offset and is invalid under RFC 3339.
- dev.harrel has two traps that silently switch format checks off or crash: the `Set` constructor, and the missing optional `jmail` jar.

dev.harrel is far smaller (249 KiB against about 3.3 MiB extra) and reads our kotlinx `JsonElement` directly. Even so, a validator whose job is to catch our own mistakes should not pass an invalid timestamp.

The A.8 sample is **schema-valid** once its abridged values (`…`) are filled in. The official crypto example is valid with both libraries.

## Method (commands run, inputs used with SHA-256, versions)

- Standalone build `spikes/e13-schema/`: `./gradlew -p spikes/e13-schema installDist [-Pslim]`, then `java -cp "build/install/e13/lib/*" e13.MainKt samples`. Run on JDK 17.0.12, 21.0.7 and Temurin 25.0.5.1 (Windows). The 17 run also had `-Dhttp(s).proxyHost=127.0.0.1 -Dhttp(s).proxyPort=9`, so any network fetch would fail visibly.
- **Schemas** (downloaded 17 Dec 2026 with owner approval). Source: `https://raw.githubusercontent.com/CycloneDX/specification/1.7.2/schema/<file>`, tag `1.7.2` = commit `349314a9d7671d7d2ca5b711a725f49a73979da6`. All four are draft-07, and their `$id` is `http://cyclonedx.org/schema/<file>`.

| File | Bytes | SHA-256 |
|---|---|---|
| `bom-1.7.schema.json` | 315 722 | `73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce` |
| `cryptography-defs.schema.json` | 17 140 | `027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44` |
| `spdx.schema.json` | 63 418 | `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` |
| `jsf-0.82.schema.json` | 8 058 | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |
| `valid-cryptography-full-1.7.json` (official example, `tools/src/test/resources/1.7/`) | 9 513 | `cb1311fda72a845113254f5757059108b6b652a4b14a701c5fd5641d7c34e7c9` |

- External `$ref`s in `bom-1.7.schema.json`: `spdx.schema.json`, `jsf-0.82.schema.json#/definitions/signature`, `cryptography-defs.schema.json#/definitions/algorithmFamiliesEnum` and `#/definitions/ellipticCurvesEnum`. Formats used: `date-time` (33), `iri-reference` (21), `date` (4), `idn-email` (2), `uri` (1).
- **Inputs**, the same for both libraries:
  - `a8-sample.json`: DESIGN A.8 sample with every `…` filled (64-hex hashes, a full UUID).
  - `a8-sample-raw.json`: the A.8 sample exactly as printed.
  - `with-licence.json`: A.8 plus `licenses[{license:{id:"Apache-2.0"}}]`, so that the spdx `$ref` must resolve.
  - `valid-cryptography-full-1.7.json`.
  - `bad-enum.json`: the official example with `assetType: "algorithmz"`.
  - `bad-date-time.json` (`2027-04-16 09:30:00`), `-2` (`2027-13-45T99:00:00Z`), `-3` (`yesterday`) and `-4` (`2027-04-16T09:30:00`, no offset).
  - `bom-1.7-evil-ref.schema.json`: the bom schema with its spdx `$ref` changed to `https://evil.example.com/spdx.schema.json`.
- **networknt setup:**
  - `SchemaRegistry.withDefaultDialect(DRAFT_7) { schemaLoader { fetchRemoteResources(false).resourceLoaders { values { add(0, ourLoader) } } } }`.
  - `ourLoader` serves the four `$id`s from the classpath, returns `null` for `json-schema.org` (built-in meta-schemas) and throws `OfflineIriRefused` for anything else.
  - `schema.validate(text, InputFormat.JSON) { it.executionConfig { formatAssertionsEnabled(true) } }`.
- **dev.harrel setup:**
  - `ValidatorFactory().withJsonNodeFactory(KotlinxJsonNode.Factory()).withEvaluatorFactory(FormatEvaluatorFactory()).withSchemaResolver(ourResolver)`.
  - `ourResolver` serves the four, returns `Result.empty()` for `json-schema.org` and throws for anything else.
  - `jmail` 2.1.0 is added (see Evidence).
- Timing: cold = build the validator plus the first validation. Warm = median and p90 of 100 validations of the official example, after 20 warm-up runs.
- Sizes from a Gradle task over separate `networknt` and `harrel` configurations. Licences from the POMs; POMs not in the cache are taken from the project's stated licence.

## Evidence (output excerpts; primary-source links with file path + line + commit/tag)

**Results** (JDK 17, identical on 21 and 25):

| Input | networknt 3.0.9 | dev.harrel 1.9.1 |
|---|---|---|
| `a8-sample.json` (filled) | VALID | VALID |
| `with-licence.json` | VALID | VALID |
| `a8-sample-raw.json` (as printed) | INVALID (9): `serialNumber` pattern, hash `content` pattern … | INVALID (9), same causes |
| `valid-cryptography-full-1.7.json` | VALID | VALID |
| `bad-enum.json` | INVALID: `/components/0/cryptoProperties/assetType enum` | INVALID, same |
| `bad-date-time` `2027-04-16 09:30:00` | INVALID (format) | INVALID (format) |
| `-2` `2027-13-45T99:00:00Z` | INVALID | INVALID |
| `-3` `yesterday` | INVALID | INVALID |
| `-4` `2027-04-16T09:30:00` (no offset) | **INVALID** | **VALID** (wrong: RFC 3339 requires `Z` or an offset) |
| unknown `$ref` IRI | **THREW** `OfflineIriRefused: schema IRI not bundled: https://evil.example.com/spdx.schema.json` | **THREW**, same |
| cold | 332–341 ms | 246–272 ms |
| warm, median / p90 | 0.36–0.41 / 0.50–0.59 ms | 0.55–0.60 / 0.74–0.87 ms |

IRIs our loaders were asked for, which proves nothing else was fetched:
```
networknt: bom-1.7, cryptography-defs, jsf-0.82, spdx (http://cyclonedx.org/schema/…), https://evil.example.com/spdx.schema.json (threw)
harrel:    bom-1.7, cryptography-defs, spdx, http://json-schema.org/draft-07/schema (→ bundled), https://evil.example.com/spdx.schema.json (threw)
```
- networknt resolves the draft-07 meta-schema internally, without asking the loader.
- Both libraries load `$ref`s **lazily**: with the A.8 sample, which has no licence ID, the evil spdx `$ref` was never followed and nothing threw. The proof needs an instance that reaches the reference (`with-licence.json`).

**dev.harrel traps found:**
1. `FormatEvaluatorFactory(Set<String>)` takes **vocabulary URIs**, not format names (bytecode: `Collections.disjoint(ctx.getActiveVocabularies(), set)`). Draft-07 has no vocabularies, so any set turns format checking off completely, and all 4 bad dates passed.
2. The default `FormatEvaluatorFactory()` needs the optional `com.sanctionco.jmail:jmail` (2.1.0, MIT). Without it, the first schema with `format: idn-email` throws `NoClassDefFoundError: com/sanctionco/jmail/JMail` while parsing.

**networknt side effects:**
- With no SLF4J provider it prints 3 lines to stderr (`SLF4J(W): No SLF4J providers were found. …`).
- It pulls in `jackson-dataformat-yaml` and `snakeyaml-engine` 3.0.1. Gradle would resolve our 3.2 pin anyway.
- Slim run: exclude both YAML artefacts and add `org.slf4j:slf4j-nop:2.0.20` (4 KiB). Every result is the same, stderr has 0 lines, and the exit code is 0.

**Size and licences:**

| Artefact | KiB | Licence |
|---|---|---|
| `com.networknt:json-schema-validator:3.0.9` | 600 | Apache-2.0 |
| `tools.jackson.core:jackson-databind:3.1.8` | 1 913 | Apache-2.0 |
| `tools.jackson.core:jackson-core:3.1.8` | 591 | Apache-2.0 |
| `com.fasterxml.jackson.core:jackson-annotations:2.21` | 80 | Apache-2.0 (project licence; POM not in cache) |
| `com.ethlo.time:itu:1.17.0` | 90 | Apache-2.0 |
| `org.slf4j:slf4j-api:2.0.20` (+ `slf4j-nop` 4 KiB) | 68 | MIT (project licence) |
| *excluded in slim:* `jackson-dataformat-yaml:3.1.8`, `snakeyaml-engine:3.0.1` | 63 + 292 | Apache-2.0 |
| **networknt slim, added to our runtime** | **≈ 3 346** | all Apache-2.0 / MIT |
| `dev.harrel:json-schema:1.9.1` | 206 | MIT |
| `com.sanctionco.jmail:jmail:2.1.0` | 43 | MIT |
| **harrel, added to our runtime** | **249** | MIT |

## Impact on DESIGN (section and data file, proposed new text; or "none")

1. **Appendix B, JSON-schema validator row:** keep networknt 3.0.9. Replace the Notes with:
   > Chosen in M0-05 over `dev.harrel:json-schema` 1.9.1, which accepts a `date-time` without an offset and needs the optional `jmail` for format checks. Pulls Jackson 3.1.8 (databind, core), `jackson-annotations` 2.21, `itu` 1.17.0 and `slf4j-api` 2.0.20. Exclude `jackson-dataformat-yaml` and `snakeyaml-engine`, and add `runtimeOnly org.slf4j:slf4j-nop` (without a provider, SLF4J prints 3 lines to stderr). Draft-07 registry; our loader is first in `resourceLoaders` and `fetchRemoteResources(false)` is set; format assertions are on per validation.

   Add `slf4j-nop = "2.0.20"` to the version catalog and remove the `# M0 E13 may switch` comment.
2. **§8.2 / A.8:** add "The A.8 sample is schema-valid once `…` is filled (M0-05)". The M4 test uses a filled copy.
3. **§10 / A.18, schema tests:** the offline-loader test must use an instance that **reaches** every external `$ref`: a licence `id` (spdx), an algorithm family and a curve (cryptography-defs), and a `signature` (jsf). Both libraries resolve lazily, so a minimal BOM would not prove the loader. Add the evil-`$ref` schema test and the four bad `date-time` values, including the no-offset case, as fixtures.
4. **§11.1 offline enforcement:** "the validator's loader is the only resource path. The draft-07 meta-schema comes from inside the networknt jar (no loader call)."
5. **Appendix G, E13 row:** "Answered 17 Dec 2026 (M0-05): networknt 3.0.9 (slim); harrel rejected on `date-time` without offset."

## Open points for the owner

1. **Size against correctness.** networknt adds about 3.3 MiB (mostly Jackson 3) next to kotlinx-serialization, while dev.harrel would add 249 KiB. I recommend networknt, because a compliance tool must not call an invalid timestamp valid, and its loader setup has no hidden traps. Do you agree, or is the download size more important to you?

Decided 17 Dec 2026: networknt (owner). Applied to DESIGN the same day: App B validator row and catalog (+ slf4j-nop), A.8 sample note, §10 #11 offline-loader and format fixtures, §11.1, App G E13.

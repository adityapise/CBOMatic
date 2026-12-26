# Bundled CycloneDX 1.7.2 schemas (offline validator)

Byte-identical copies used by `dev.cbomatic.outputs.schema.CdxValidator` (DESIGN §8.2, §11.1, Appendix B). Do not edit.
The validator serves only these four `$id`s (`http://cyclonedx.org/schema/<file>`) and throws on any other IRI.

Source: https://github.com/CycloneDX/specification, tag `1.7.2`, commit `349314a9d7671d7d2ca5b711a725f49a73979da6`,
path `schema/<file>`. Downloaded 17 Dec 2026 (M0-05). Licence: Apache License 2.0 (CycloneDX specification repository).

| File | Bytes | SHA-256 |
|---|---|---|
| `bom-1.7.schema.json` | 315 722 | `73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce` |
| `cryptography-defs.schema.json` | 17 140 | `027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44` |
| `spdx.schema.json` | 63 418 | `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` |
| `jsf-0.82.schema.json` | 8 058 | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

The hashes match spikes/results/M0-05-E13-schema.md and tools/src/main/resources/cyclonedx-1.7.2/README.md.
`CdxValidatorOfflineTest` checks them.

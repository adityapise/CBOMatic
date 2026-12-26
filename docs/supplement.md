# The supplement file (schema version 1)

Some facts cannot be read from an app: who supplies it, its licence, or when a key was created. You write them once
in a small YAML file, the *supplement*, and pass it on every scan with `--supplement FILE`. Your values are then never
lost between runs.

Start from `examples/supplement.example.yaml`. After a scan, `READ-ME-FIRST.txt` lists every field that is still
open ("OPEN ITEMS TO FILL BEFORE SUBMITTING") with the asset's `bomRef`, ready to copy into the file.

```powershell
cbomatic scan app-release.aab --supplement supplement.yaml
```

## Rules

- The file is YAML, UTF-8, at most 5 MiB. Anchors, aliases and custom tags are not allowed; a key may appear once.
- Only the fields below exist. Any other field stops the scan with `CBM-E009` and the line number, for example
  `CBM-E009 - the supplement file has a mistake: Supplement line 7: unknown field 'product.vendor' (allowed: name, version, supplier, origin, license, author, appSigningCertSha256). Correct the file and run again.`
- An empty value (`license:`) counts as "not given".
- **Command line first.** A value given on the command line wins over the file; the file wins over CBOMatic's default
  (`--supplier`, `--author`, `--origin`, `--license`, `--app-signing-cert-sha256`, `--subject-name`, `--subject-version`).
- **Observed values stay.** A declared value never replaces a value CBOMatic found in the app. If they differ, the
  output shows the conflict (rule `SUPPLEMENT-CONFLICT`).
- A `bomRef` that matches nothing in the scan gives warning `CBM-W006` and is listed in `READ-ME-FIRST.txt` under
  "ORPHANED SUPPLEMENT ENTRIES". The scan continues.
- The SHA-256 of the file is recorded in the CBOM and in `summary.json`, so a reviewer can tell which supplement was used.

## Top level

| Field | Required | Allowed values |
|---|---|---|
| `schemaVersion` | yes | `1` |
| `product` | no | a map, see below |
| `assets` | no | a list, see below |

## `product:`

| Field | Goes to | Allowed values |
|---|---|---|
| `name` | Table 8 "Model Name" (CLI: `--subject-name`) | text |
| `version` | Table 8 "Version" (CLI: `--subject-version`) | text |
| `supplier` | CycloneDX `metadata.supplier`; Table 8 "Vendor & Origin Information" (CLI: `--supplier`, alias `--vendor`) | text |
| `origin` | Table 8 "Vendor & Origin Information", origin part (CLI: `--origin`) | text |
| `license` | Table 8 "License Information" (CLI: `--license`) | text |
| `author` | CycloneDX `metadata.authors`; SBI Appendix-T "Author of CBOM data" (CLI: `--author`) | text |
| `appSigningCertSha256` | product identity rows: the Play app-signing certificate (CLI: `--app-signing-cert-sha256`) | 64 hexadecimal characters; colons allowed; upper or lower case |

## `assets:` entries

| Field | Required | Goes to | Allowed values |
|---|---|---|---|
| `bomRef` | yes | which asset the entry is about | the `bomRef` exactly as in `READ-ME-FIRST.txt` or `cbom.cdx.json`; each `bomRef` once |
| `id` | no | `relatedCryptoMaterialProperties.id` | text |
| `state` | no | `relatedCryptoMaterialProperties.state` | `pre-activation`, `active`, `suspended`, `deactivated`, `compromised`, `destroyed` (CycloneDX 1.7); also `expired` (written as `deactivated`) and `revoked` (written as `compromised`) |
| `creationDate` | no | `relatedCryptoMaterialProperties.creationDate` | date-time `YYYY-MM-DDThh:mm:ss` with `Z` or an offset such as `+05:30`; fractions of a second allowed; written in UTC with `Z` |
| `activationDate` | no | `relatedCryptoMaterialProperties.activationDate` | as `creationDate` |

## Errors

| Code | When |
|---|---|
| `CBM-E009` (exit 2) | the file cannot be read, is not YAML, is larger than 5 MiB, has an unknown field, a wrong type, a state outside the list, a date-time without an offset, or a `bomRef` twice |
| `CBM-W006` (warning) | a `bomRef` matches no asset of this scan |

`init-supplement`, selectors (one entry for many assets) and more fields arrive in v0.2.

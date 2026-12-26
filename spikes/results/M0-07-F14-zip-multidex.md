# M0-07: ART multidex rule and libziparchive rejection checks (Appendix G F14)
Date: 2026-12-17   Agent session: M0-07   Appendix G items: F14

## Answer (one paragraph, yes/no first)

**(1) Yes.** ART opens `classes.dex`, `classes2.dex`, `classes3.dex`, … as a **contiguous chain** and stops at the first name that is not found. There is no `classes1.dex`: index 1 is `classes2.dex`. Two details the design does not have yet:
- a **zero-length** `classesN.dex` in the chain fails the whole load;
- **any error other than "not found"** (for example a bad or truncated DEX in the chain) fails the whole load. ART does not skip the bad entry and continue.

**(2) Yes for duplicates; only partly for the other two, and Android rejects more than the design lists.**
- **Duplicate names:** rejected when the archive is opened, so the whole APK fails.
- **Local-header name differs from the central-directory name:** rejected, but **only when that entry is looked up** (`FindEntry`), not at open.
- **Unsupported compression method:** only fails when that entry is **extracted**.
- **The encrypted flag is not checked at all.**

The design does not list these Android rejections yet:
- any bytes **before the first local header** (offset 0 must be `PK\3\4`), which is the Janus defence;
- a central-directory name that is **not valid UTF-8 or contains NUL**;
- **trailing bytes after the EOCD comment**, where the EOCD found first from the end decides and there is no second try;
- `cd_offset + cd_size > eocd_offset`;
- a local-header offset at or after the central directory;
- an **empty** archive;
- a local header whose CRC or sizes differ from the central directory when there is no data descriptor.

A.19 treats several of these as `ANOMALOUS-INPUT` or does not check them.

## Method (commands run, inputs used with SHA-256, versions)

Desk check only; no code. Sources were read from `android.googlesource.com` with `?format=TEXT` at the Android 17 tags:

| Repository | Tag | Commit | File (SHA-256 of the fetched text) |
|---|---|---|---|
| `platform/art` | `android-17.0.0_r2` | `17abc0efe3aaf5bf18abc9de2c3c9d01f7af84d2` | `libdexfile/dex/dex_file_loader.cc` (`6ef5bb9c…3d64`) |
| `platform/system/libziparchive` | `android-17.0.0_r2` | `34d05374ccef9b94740886ba56a9c777dc757dc6` | `zip_archive.cc` (`1cf0e871…6f49`), `zip_cd_entry_map.cc` (`9ef14c39…e024`), `entry_name_utils-inl.h` (`be1d397d…62d4`), `zip_archive_common.h` |

## Evidence (output excerpts; primary-source links with file path + line + commit/tag)

### (1) ART multidex (`libdexfile/dex/dex_file_loader.cc`, art `17abc0ef`)

| Fact | Line(s) | Excerpt |
|---|---|---|
| Entry names | 158–159 | `return (index == 0) ? "classes.dex" : StringPrintf("classes%zu.dex", index + 1);` |
| Chain stops at the first missing name | 405–421 | `for (size_t i = 0;; ++i) { … if (!ok) { // We keep opening consecutive dex entries as long as we can (until entry is not found). if (*error_code == kEntryNotFound) { return i > 0 \|\| allow_no_dex_files; } return false; }` |
| Any other error fails the load | 419 | `return false;` (not `continue`) |
| Zero-length entry is an error | 572–576 | `if (zip_entry->GetUncompressedLength() == 0) { … "has zero length" … kDexFileError; return false; }` |
| Checksum pass uses the same chain | 194–200 | same loop, `if (zip_entry == nullptr) break;` |
| A 041 container inside a zip entry is walked | 625–660 | `while (true) { DexLocation multidex_location(location.Base(), *multidex_count); ++(*multidex_count); …` (agrees with M0-01) |
| Warning only above 100 DEX files | 52, 426–430 | `kWarnOnManyDexFilesThreshold = 100` (no limit) |
| Unaligned stored DEX is extracted, not rejected | 590–598 | "Falling back to extracting file." |

### (2) libziparchive (`zip_archive.cc` unless noted; libziparchive `34d05374`)

"Open" means `OpenArchive` fails, so the whole archive is unusable. "Entry" means it fails only when that entry is looked up or extracted.

| # | Check (exact condition) | When | Lines | Error | In A.19? |
|---|---|---|---|---|---|
| 1 | File length > 256 GiB, or < 22 bytes (EOCD size) | open | 79, 372–380 | `kInvalidFile` | no (irrelevant at our limits) |
| 2 | EOCD search over the last `min(len, 65535+22)` bytes **from the end**; the **first signature found** is used | open | 394, 300–313 | `kInvalidFile` if none | partly: A.19 keeps looking for an earlier candidate |
| 3 | `eocd_offset + 22 + comment_length != file_length` → reject (no trailing bytes, no second candidate) | open | 319–326 | `kInvalidFile` | **differs**: A.19 tries the next candidate |
| 4 | Any of `num_records_on_disk`, `num_records`, `cd_size`, `cd_start_offset`, `comment_length` saturated → ZIP64 EOCD locator + record required, with offset checks | open | 328–337, 214–268 | `kInvalidFile` / `kInvalidOffset` | yes (ZIP64) |
| 5 | `cd_start_offset + cd_size > eocd_offset` | open | 343–347 | `kInvalidOffset` | **no** |
| 6 | Zero entries | open | 413–416 | `kEmptyArchive` | **no** |
| 7 | Each CD record: signature `PK\1\2`; name, extra and comment lengths inside the CD; CD advance consistent | open | 560–573, 580–595, 623–626 | `kInvalidFile` / `kInvalidEntryName` | partly (implicit in parsing) |
| 8 | Local-header offset `>= cd_offset` | open | 610–614 | `kInvalidFile` | **no** (A.19 only checks data end < cdOffset) |
| 9 | Name not valid UTF-8, or contains NUL (`entry_name_utils-inl.h:27–62`) | open | 617–620 | `kInvalidEntryName` | **differs**: A.19 maps to U+FFFD + `ANOMALOUS-INPUT` |
| 10 | Duplicate name (byte-equal) | open | `zip_cd_entry_map.cc:59–61, 97–98` | `kDuplicateEntry` | yes (`CBM-E005`) |
| 11 | **Bytes at offset 0 must be the LFH signature `PK\3\4`** (comment: bug 64211847) | open | 650–663 | `kInvalidFile` | **differs**: A.19 treats a preamble as `ANOMALOUS-INPUT` only |
| 12 | LFH signature at the entry's offset | entry | ~869–871 | `kInvalidOffset` | yes |
| 13 | LFH name **length** ≠ CD name length | entry | 877–880 | `kInconsistentInformation` | yes (at open in A.19) |
| 14 | LFH name **bytes** ≠ CD name | entry | 910–912 | `kInconsistentInformation` | yes |
| 15 | LFH extra field out of range; ZIP64 extra consistency (both sizes `0xFFFFFFFF` or neither) | entry | 917–933 | `kInvalidOffset` / `kInvalidFile` | partly |
| 16 | Data-descriptor bit (gpbf bit 3) differs between LFH and CD | entry | 980–983 | **warning only** | n/a |
| 17 | No data descriptor: CD and LFH must agree on CRC, compressed size and uncompressed size | entry | 987–996 | `kInconsistentInformation` | **no** |
| 18 | Data offset > `cd_offset`; `data_offset + compressed_length > cd_offset`; for STORED, `uncompressed_length` too | entry | 1018–1035 | `kInvalidOffset` | yes (data end < cdOffset) |
| 19 | Method other than STORED (0) or DEFLATED (8) | extract | 1607–1617 (`return_value = -1`) | failure on extract | **differs**: A.19 rejects at open (`CBM-E005`) |
| 20 | Data descriptor present: CD sizes/CRC must match the descriptor | extract | 760–782 | `kInconsistentInformation` | no |
| 21 | CRC mismatch after extraction | extract | 1625–1629 | `kInconsistentInformation` | yes (diagnostic, entry skipped) |
| 22 | **Encrypted flag (gpbf bit 0): no check anywhere** (only `kGPBDDFlagMask 0x0008` and compression-level bits are defined, `zip_archive_common.h:278–283`) | — | — | none | A.19 is stricter (`CBM-E004`) |
| 23 | Overlapping entries: no check | — | — | none | A.19 is stricter (`ANOMALOUS-INPUT`) |

Not verified here: which entries the package installer actually looks up and extracts (manifest, `resources.arsc`, DEX, native libraries). Per-entry checks (12–21) make an APK uninstallable only if that entry is read, so I mark those rows "entry" or "extract" and do not claim more.

## Impact on DESIGN (section and data file, proposed new text; or "none")

Principle: **anything libziparchive rejects at open is not installable → `ARCHIVE-NOT-INSTALLABLE`** (exit 2; `--force-anomalous` scans anyway, coverage at most REDUCED). Our stricter checks, which Android does not make, stay as `ANOMALOUS-INPUT` signals, not input errors.

1. **§4.6 "Not installable" and A.19 zip reader, rewrite the list:**
   > Not installable (libziparchive rejects at open, M0-07): no EOCD in the last 65 557 bytes; the **last** EOCD signature (highest offset) does not end exactly at EOF (no second candidate); `cd_offset + cd_size > eocd_offset`; zero entries; a CD record out of range; a local-header offset ≥ `cd_offset`; a name that is not valid UTF-8 or contains NUL; a byte-equal duplicate name; **bytes at offset 0 that are not `PK\x03\x04`** (any preamble).
   >
   > Not installable if the entry is read (A.19 checks every entry at open): LFH signature, LFH name length/bytes ≠ CD name, extra field out of range, data beyond `cd_offset`, CRC or sizes ≠ CD without a data descriptor.
   >
   > Stricter than Android (`ANOMALOUS-INPUT`, not an error): encrypted flag (Android does not check; we cannot read the entry, so `CBM-E004` only if that entry is needed, otherwise a signal); a method other than 0/8 (Android fails only on extraction; `CBM-E005` if the entry is the manifest, `resources.arsc` or a chain DEX, otherwise a signal); overlapping data ranges; data-descriptor bit mismatch.
2. **A.19, change these lines:**
   - "accept the last candidate whose comment length ends exactly at EOF; otherwise `CBM-E008`" becomes "use the highest-offset EOCD signature; if it does not end exactly at EOF → `ARCHIVE-NOT-INSTALLABLE`".
   - "Preamble … `ANOMALOUS-INPUT` (`ZIP-PREAMBLE`), not fatal" becomes "Preamble → `ARCHIVE-NOT-INSTALLABLE` (`ZIP-PREAMBLE`); the Janus diagnostic stays, as the more specific name when the preamble is a DEX".
   - "names decoded as UTF-8, malformed bytes → U+FFFD and `ANOMALOUS-INPUT`" becomes "invalid UTF-8 or NUL in a name → `ARCHIVE-NOT-INSTALLABLE`".
   - Add "LFH vs CD CRC/size mismatch without a data descriptor → `ARCHIVE-NOT-INSTALLABLE` if the entry is one we read".
   - Fix the preamble formula: A.19 computes `eocdOffset − (cdOffset + cdSize)`, which measures a gap **between the central directory and the EOCD**, not bytes before the first entry. Android allows that gap but rejects bytes before offset 0 (check 11). New text: "preamble = bytes before the first local header: offset 0 is not `PK\x03\x04`, or `cdOffset` as recorded does not point at a `PK\x01\x02` (the archive was shifted) → `ARCHIVE-NOT-INSTALLABLE` (`ZIP-PREAMBLE`); a gap between CD end and EOCD → `ANOMALOUS-INPUT` (`ZIP-CD-GAP`), not fatal, as Android accepts it".
3. **§5.1.2 DEX set, add:**
   > A zero-length `classesN.dex`, or a chain DEX that fails to parse, means ART fails to load the app's code. CBOMatic then scans the rest of the chain, records diagnostic `DEX-CHAIN-BROKEN` and signal `ANOMALOUS-INPUT`, and the coverage note says "ART would refuse this DEX set". `classes1.dex` is not part of the chain (index 1 is `classes2.dex`) and is treated like any other DEX outside the chain.
4. **A.18 hostile fixtures (`ZipBuilder`), add:** preamble only (not DEX), invalid-UTF-8 name, NUL in name, zero entries, trailing byte after the EOCD comment, a fake EOCD inside the comment, `cd_offset + cd_size > eocd_offset`, LFH CRC ≠ CD CRC, encrypted flag on an unused entry (signal only), method 12 (bzip2) on an unused entry (signal only), zero-length `classes2.dex`, `classes1.dex`.
5. **Appendix G, F14 row:** "Answered 17 Dec 2026 (M0-07): chain confirmed (`dex_file_loader.cc:405–421`, art `17abc0ef`); libziparchive checks listed with lines (libziparchive `34d05374`); A.19 aligned."

## Open points for the owner

1. **Preamble becomes an input error (Impact 1–2).** Android refuses any file whose first bytes are not a zip local header. That makes such an APK uninstallable, so reporting it as "not installable" (exit 2) is correct and matches Android. A self-extracting or wrapped file would now stop with exit 2 unless `--force-anomalous` is used. OK?
2. **Encrypted flag and unknown methods stay stricter than Android, but only as signals** unless the entry is one we must read. OK?

Decided 17 Dec 2026 (owner): (1) preamble -> not installable, exit 2 (`--force-anomalous` still scans); (2) encrypted flag / unknown method -> signal unless the entry is needed. Applied the same day: DESIGN §4.6, §5.1.2, A.18 ZipBuilder, A.19 zip reader, error table CBM-E004/E005, App G F14.

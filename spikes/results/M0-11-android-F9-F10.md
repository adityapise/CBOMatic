# M0-11: Android facts F9, F10

Date: 2026-12-18. Method: primary sources only (project repositories at a named tag or commit, official docs, artefacts from Google Maven). No spike code. Downloads and extracted files are in the session scratchpad only, not in the repo. No device or emulator was used.

## Summary

| Item | Answer | Evidence |
|---|---|---|
| F9 SQLCipher defaults | **1.x:** PBKDF2-HMAC-SHA1, 4 000 iterations, AES-256-CBC, no HMAC, page 1024. **2.x:** as 1.x plus HMAC-SHA1. **3.x:** PBKDF2-HMAC-SHA1, 64 000 iterations, AES-256-CBC + HMAC-SHA1, page 1024. **4.x:** PBKDF2-HMAC-SHA512, 256 000 iterations, AES-256-CBC + HMAC-SHA512, page 4096. **5.x (rc only, not released):** PBKDF2-HMAC-SHA512, 256 000 iterations, then KBKDF + **AES-256-GCM** (XAES-256-GCM-like), 16-byte tag, no HMAC, page 8192. | Table F9-1 |
| F9 Realm encryption (record only) | 64-byte key: bytes 0–31 = AES-256-CBC key, bytes 32–63 = HMAC-SHA224 key. Per-page IV and HMAC. | realm-core `v20.1.5` (`b4192c46`), `src/realm/util/encrypted_file_mapping.cpp` lines 370–373 (`hmac_sha224(..., Span(m_key).sub_span<32>())`) and 634 (`EVP_aes_256_cbc(), ..., m_key.data()`); `aes_cryptor.hpp` line 114 (`std::array<uint8_t, 64> m_key`), line 103 (`Hmac = std::array<uint8_t, 28>`) |
| F9 NPCI UPI Common Library | Package prefix **`org.npci.upi.security.`** (sub-packages seen: `services` with `CLServices`, and `pinactivitycomponent`). Native library **`libSecureComponent.so`**, JNI class `org/npci/upi/security/pinactivitycomponent/OfflineNativeDefenderService`. Shipped to PSPs as `Securecomponent-release-signed_{version}.aar`. | NPCI "UPI Common Library Specifications" v1.7 (Table F9-2); public-domain reimplementation `52-1ab/opensc` @ `0a1fc880` (Table F9-2). No bank app was decompiled or named. |
| F9 Rust `ring` | **ring has no version string.** Its version shows in two places: (a) the C/asm symbol prefix `ring_core_<maj>_<min>_<patch>_` (0.17.x; 0.16.x used `GFp_`). These are symbol names, so they are not usable under "version strings only, no symbol tables". (b) Rust panic-location paths `…/ring-<ver>/src/…` in read-only data. **(b) was not checked on a real binary.** | ring 0.17.14 crate (SHA-256 `a4689e6c…83b7`): `Cargo.toml` line 18 `links = "ring_core_0_17_14_"`; `build.rs` lines 275–289 and 782–816; `src/prefixed.rs` lines 1–21. ring 0.16.20 crate (`3053cf52…c8fc`): `links = "ring-asm"`, `include/GFp/*.h` |
| F9 Xamarin / .NET assembly store | **Magic `XABA` (u32 LE `0x41424158`) in every version, but the file name and wrapping change.** .NET 8: `assemblies/assemblies.blob` + `assemblies/assemblies.<abi>.blob` (+ `assemblies.manifest`), raw store, format v1. .NET 9: `lib/<abi>/libassemblies.<abi>.blob.so`, an ELF wrapper with the store at file offset 0x4000, format v2. .NET 10: `lib/<abi>/libassembly-store.so`, ELF wrapper, format v3. .NET 11: `lib/<abi>/libassembly-store.so`, a real ELF whose payload is at exported symbol `_assembly_store`, format v3. Store turned off (.NET 9+): one `lib/<abi>/lib_<Name>.dll.so` per assembly (satellites `lib-<culture>_<Name>.dll.so`). Compressed assemblies: magic `XALZ` (`0x5A4C4158`) up to .NET 10. | Table F9-3 |
| F9 Cronet + X25519MLKEM768 | **On Android, X25519MLKEM768 is on by default from Chromium 133** (`133.0.6943.0`). In M131–M132 ML-KEM replaced Kyber but stayed **off on Android/iOS**. From M139 the feature flags are gone and PQ is on unconditionally (`post_quantum_key_agreement_enabled = true`). On Google Maven, `cronet-embedded` goes from 119.6045.31 (has `X25519Kyber768Draft00`, off by default on Android) straight to 141.7340.3. Today's `cronet-bundled` 500.1.0 ships `libcronet.155.0.8059.16.so`, which contains the string `X25519MLKEM768`. | Table F9-4 |
| F9 SafetyNet shutdown | **31 January 2025.** "Starting January 31, 2025, all calls to the SafetyNet Attestation API will stop working." | Google `safetynet-api-clients` group, "[Reminder] SafetyNet Attestation API support ending", posted 18 Nov 2024 (https://groups.google.com/g/safetynet-api-clients/c/qcMXTCpHReg). The developer.android.com pages `training/safetynet/attestation` and `privacy-and-security/safetynet/deprecation-timeline` now redirect to the Play Integrity overview (checked 18 Dec 2026), so they no longer state the date. |
| F10 Hermes HBC magic | **u64 LE `0x1F1903C103BC1FC6`; file bytes `C6 1F BC 03 C1 03 19 1F`.** The same in every Hermes line checked, including Hermes V1. Delta-prepped form: `~MAGIC`, bytes `39 E0 43 FC 3E FC E6 E0` (not executable; recognise as HBC too). Bytecode version (u32 at offset 8): **96** for legacy Hermes (RN ≤ 0.83 default; Hermes 0.14–0.17), **98** for Hermes V1 `250829098.x` (RN 0.84–0.87), **99** for `260318099.x` (RN 0.88–0.89), **100** on `static_h` (unreleased). | Table F10-1 |
| F10 HBC string table | Header 128 bytes in both lines. Segments in order: function headers, string kinds, identifier hashes, **small string table** (`stringCount` × u32: `isUTF16:1, offset:23, length:8`; length 255 = overflow), **overflow table** (`overflowStringCount` × {u32 offset, u32 length}), **string storage** (`stringStorageSize` bytes; ASCII strings 1 byte/char, `isUTF16` strings UTF-16LE). The string-table layout is the same in legacy and V1. V1 renames or replaces the buffers after string storage. | Table F10-1 |
| F10 pinned RN for the HBC test file | **Hermes 0.14.0 (bytecode 96), owner decision 18 Dec 2026.** This is the legacy Hermes line shipped by RN 0.83 (default) and RN 0.84 (opt-out), and the bytecode most apps in the field use. Compiled from our own ≤ 20-line JS (licence: own, Apache-2.0; compiler MIT). The first proposal was RN 0.89.1 / `hermes-compiler` 260318099.0.9 (bytecode 99). | RN `v0.83.0` (`a98aa814`) `version.properties` `HERMES_VERSION_NAME=0.14.0`; `hermes-v0.14.0` (`7ad93ab3`) `BytecodeVersion.h` line 23 `BYTECODE_VERSION = 96` |

## Table F9-1: SQLCipher defaults per major version

| Major | KDF | Iterations | Cipher | Page integrity | Page size | Source |
|---|---|---|---|---|---|---|
| 1 | PBKDF2-HMAC-SHA1 | 4 000 | AES-256-CBC | none | 1024 | `cipher_compatibility = 1` table in `v5.0.0-rc.1` `src/sqlcipher.c` lines 3984–3999 |
| 2 | PBKDF2-HMAC-SHA1 | 4 000 | AES-256-CBC | HMAC-SHA1 (HMAC key via 2-iteration PBKDF2) | 1024 | same file, lines 4001–4016 |
| 3 | PBKDF2-HMAC-SHA1 | 64 000 | AES-256-CBC | HMAC-SHA1 | 1024 | same file, lines 4018–4033; `v3.4.2` `src/crypto.h` line 55 `CIPHER "aes-256-cbc"`, line 66 `PBKDF2_ITER 64000` |
| 4 | PBKDF2-HMAC-SHA512 | 256 000 | AES-256-CBC | HMAC-SHA512 | 4096 | `v4.22.0` (`9c847bda`, latest stable) `src/sqlcipher.c` line 119 `PBKDF2_ITER 256000`, lines 306–309 (page 4096, `SQLCIPHER_HMAC_SHA512`, `SQLCIPHER_PBKDF2_HMAC_SHA512`); `src/crypto_openssl.c` line 83 `EVP_aes_256_cbc()` |
| 5 (**rc only**) | PBKDF2-HMAC-SHA512 (extended output gives the key material), then KBKDF per page | 256 000 | **AES-256-GCM**, 16-byte tag, 12-byte KBKDF context ("similar to XAES-256-GCM") | GCM tag (HMAC off) | 8192 | `v5.0.0-rc.1` (`34202f41`) `src/sqlcipher.c` lines 149, 170 (`DEFAULT_CIPHER_FLAGS (CIPHER_FLAG_AEAD)`), 174 (`CIPHER_DEFAULT_PAGE_SZ 8192`), 378–381; `src/crypto_openssl.c` lines 374 (`EVP_aes_256_gcm()`), 376 (tag 16), 382–386, 540–544 |

Notes:
- All values are compile-time or `PRAGMA` defaults. An app can change them (`PRAGMA kdf_iter`, `cipher_compatibility`, `cipher_default_*`), so a v0.1 component note can only say "defaults for SQLCipher <major>".
- The SQLCipher version string sits in the native library as `CIPHER_VERSION_NUMBER` (`4.22.0`, `5.0.0-rc.1`; `CIPHER_VERSION "3.4.2"` in 3.x). The existing `sqlcipher` fingerprint regex in A.16 has `version: null`. A versioned regex is proposed below, but was not checked on a real binary.
- Tag list read on 18 Dec 2026: newest is `v5.0.0-rc.1`; newest stable is `v4.22.0`.

## Table F9-2: NPCI UPI Common Library evidence

| Source | What it shows |
|---|---|
| NPCI, "Unified Payments Interface Common Library Specifications, Version 1.7" (49 pages; document history 22-03-2016 … CL 1.7), publicly hosted by Razorpay (a payment gateway, not a bank) at `razorpay.com/docs/build/browser/assets/images/upi-common-library-spec-android-17.pdf`, SHA-256 `1363720faf1db3d73d79900634d914ff7b302306b9ebd01b9e0496bf5e8c799b` | §3.1: the CL is shipped as "Android Security Component (`Securecomponent-release-signed_{version}.aar`)", verified with `jarsigner`. Sample code: `CLServices.initService(this, new ServiceConnectionStatusNotifier() { … serviceConnected(CLServices services) … })`; services `getChallenge`, `registerApp`, `getCredential`. **The spec does not print the Java package name.** |
| `github.com/52-1ab/opensc` @ `0a1fc88041f4e4b29792b6668bd31374424a05df` (2026-10-23; public domain / Unlicense) | `secure_component.c` line 29: `#define CLS "org/npci/upi/security/pinactivitycomponent/OfflineNativeDefenderService"` (the JNI class of the native library). README line 3: "Single-file reimplementation of `libSecureComponent.so` (NPCI's Common Library)". `lite/oracle/src/LiteOracle.java` line 12: `PKG = "org.npci.upi.security.pinactivitycomponent."`. `run_waydroid_sync.sh` line 17: "a dex/jar containing `org/npci/upi/security`". |
| Pithus public static-analysis report for **BHIM** (`in.org.npci.upiapp`, NPCI's own app) | A search-result snippet lists `org/npci/upi/security/services/CLServices` and `CLRemoteResultReceiver`. **The page could not be opened from this network (connection reset), so this is not verified.** |

## Table F9-3: .NET for Android assembly store, per release

dotnet/android tags (commit of the tagged tree): `34.0.154` (.NET 8, `82d8938c`), `35.0.105` (.NET 9, `1dcfb6f8`), `36.1.135` (.NET 10, `8fa045db`), `37.2.65` (.NET 11, `7a58e3ca`; the 37.x line pairs with the `release/11.0.1xx` branches). Paths below are under `src/Xamarin.Android.Build.Tasks/`.

| .NET | Entry in APK | Container | Store format version | Evidence |
|---|---|---|---|---|
| 8 | `assemblies/assemblies.blob` (index store) + `assemblies/assemblies.<abi>.blob`, plus `assemblies.manifest` (text) | raw file | 1 | `Utilities/AssemblyStore.cs` lines 16 (`BlobVersion = 1`), 27–28 (`"assemblies"`, `".blob"`), 78 (manifest); `Tasks/BuildApk.cs` line 121 (`"assemblies/"`); `Documentation/project-docs/AssemblyStores.md` lines 65–69 |
| 9 | `lib/<abi>/libassemblies.<abi>.blob.so` | ELF wrapper made by `DSOWrapperGenerator`, payload section at file offset **0x4000** | 2 (`0x80000002` on 64-bit, plus ABI bits) | `Utilities/AssemblyStoreGenerator.cs` lines 50–54, 104; `Tasks/BuildApk.cs` line 457 (`"lib" + name`); `Utilities/DSOWrapperGenerator.cs` doc comment (payload at 16 KiB, "MUST NOT be stripped") |
| 10 | `lib/<abi>/libassembly-store.so` | ELF wrapper (as in 9) | 3 (`0x80000003`) | `Utilities/AssemblyStoreGenerator.cs` lines 53, 56, 110; `Tasks/WrapAssembliesAsSharedLibraries.cs` line 71 |
| 11 | `lib/<abi>/libassembly-store.so` | real ELF; payload in a loadable section at exported symbol `_assembly_store` (`dlopen` + `dlsym`) | 3 | `Utilities/AssemblyStoreGenerator.cs` line 114; `Utilities/DlopenAssemblyStoreGenerator.cs` lines 15, 23, 32; `AssemblyStores.md` at `37.2.65` |

Common to all: header `{u32 magic 0x41424158 "XABA", u32 version, u32 entry_count, u32 index_entry_count, u32 index_size}`, little-endian. In .NET 11, assembly data starts at a 16-byte-aligned offset. Store disabled (.NET 9+): discrete entries `lib_<Name>.dll.so` / `lib-<culture>_<Name>.dll.so` (`Utilities/MonoAndroidHelper.Basic.cs` lines 199–201 at `35.0.105`). LZ4 compression uses magic `XALZ` (`0x5A4C4158`, `Utilities/AssemblyCompression.cs` at 34/35/36). No `XALZ` constant was found in Build.Tasks at `37.2.65`.

Impact on §5.7: the code-bytes share must find .NET code in `lib/<abi>/*.so` entries (9+), not only in `assemblies/` (8). Detection: an ELF entry with `XABA` at offset 0x4000 (9, 10) or at the `_assembly_store` symbol (11; needs the dynamic symbol table, which A.16 otherwise avoids). For 11, a fallback that needs no symbols: scan the ELF's PT_LOAD read-only segments for `XABA` followed by a plausible version u32 (`3 | flags`). Per-ABI copies count once (existing rule).

## Table F9-4: Chromium / Cronet post-quantum key exchange on Android

`net/base/features.cc` (chromium/src, gitiles `?format=TEXT`):

| Tag | `kPostQuantumKyber` on Android | `kUseMLKEM` | Effect on Android |
|---|---|---|---|
| `124.0.6367.0`, `128.0.6613.0` | DISABLED (`#if BUILDFLAG(IS_ANDROID) \|\| BUILDFLAG(IS_IOS)`) | — | no PQ (desktop: X25519Kyber768Draft00) |
| `131.0.6724.0` | DISABLED | DISABLED | no PQ |
| `131.0.6778.0`, `132.0.6779.0`, `132.0.6834.245` (M132 stable) | DISABLED | ENABLED | no PQ (desktop: X25519MLKEM768) |
| `133.0.6943.0` (M133 branch point), `133.0.6943.184` | **ENABLED** (no platform condition) | ENABLED | **X25519MLKEM768 on** |
| `134.0.6944.0` … `138.0.7152.0` | ENABLED | ENABLED | on |
| `139.0.7205.0`, `140.0.7259.0` | flag removed | flag removed | on: `net/ssl/ssl_config_service.h` line 47 `bool post_quantum_key_agreement_enabled = true;`; `net/socket/ssl_client_socket_impl.cc` lines 678–680 groups `{SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519, SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1}` |

Cronet does not override this. `components/cronet/cronet_context.cc` and `url_request_context_config.cc` at `141.0.7340.3` contain no "quantum", "kyber" or "mlkem". An app could still change it through experimental options; that was not checked.

Google Maven `org.chromium.net` (maven-metadata `lastUpdated` 20261001092658): `cronet-embedded` versions … 113.5672.61, 119.6045.31, 141.7340.3, 143.7445.0, 500.0.1, 500.0.2, 500.1.0. Version 500.x is a stub (`cronet-embedded-500.1.0.aar` SHA-256 `a563c065…7bc7354` holds only a manifest) that depends on `cronet-bundled` `[500.1.0]`.

| Artefact | Native library | Strings in arm64 library |
|---|---|---|
| `cronet-bundled-500.1.0.aar` (SHA-256 `fa286aeebe66dcab4a64df017d566cb8ec563c3bb63af527997c3a4e056bf295`) | `jni/<abi>/libcronet.155.0.8059.16.so` (arm64 SHA-256 `a1e67b83633a7cd848d6e5b023c77a89c4536360ee9ddd1db58688fff43abe38`) | `X25519MLKEM768` ×1, `MLKEM1024` ×1, `X25519Kyber768Draft00` ×0, `155.0.8059.16` ×2, `third_party/boringssl` ×88 |
| `cronet-embedded-119.6045.31.aar` (SHA-256 `deb86f6461464bd0f055284495b511f3f965066c4db334c9897dd6385586ffd8`) | `jni/arm64-v8a/libcronet.119.0.6045.31.so` | `X25519Kyber768Draft00` ×1, `X25519MLKEM768` ×0 |

So the Chromium version is in the library file name (`libcronet.<a.b.c.d>.so`), and the existing A.16 glob `libcronet.*.so` already captures it. A Cronet ≥ 133 component can say "X25519MLKEM768 enabled by default in this Cronet version (Chromium ≥ 133); use per connection not determinable statically". This stays CAPABILITY, never HYBRID use (§5.6). Cronet from Google Play services (`play-services-cronet`) is not in the APK, so this does not apply to it.

## Table F10-1: Hermes bytecode (HBC)

Sources: `include/hermes/BCGen/HBC/BytecodeFileFormat.h` and `BytecodeVersion.h` in facebook/hermes.

| Hermes ref (commit) | Used by RN | `MAGIC` line | `BYTECODE_VERSION` | Header |
|---|---|---|---|---|
| `hermes-2024-09-09-RNv0.76.0-db6d12e2…` | 0.76 | 27 | 96 | 128 B, `padding[19]` |
| `hermes-2025-09-01-RNv0.82.0-265ef62f…` | 0.82 | 27 | 96 | same |
| `hermes-v0.14.0` (`7ad93ab3`) | 0.83 (default) | 27 | 96 | same (`padding[19]` line 97) |
| `hermes-v0.14.1` (`5a1485fd`) | 0.84 (legacy opt-out) | — | 96 | same |
| `hermes-v0.17.0` (`829dcd74`) | 0.86 (legacy opt-out) | 27 | 96 | same: header struct line 70, `SmallStringTableEntry` line 169, `OverflowStringTableEntry` line 212, segment order line 407 |
| `hermes-v250829098.0.19` (`40b4c8d4`) | V1: 0.82–0.83 opt-in, 0.84–0.86 default, 0.87 only | — | 98 | not compared |
| `hermes-v260318099.0.9` (`68272abc`) | 0.88–0.89 | 30 | 99 | 128 B, `padding[15]`: `arrayBufferSize` → `literalValueBufferSize`, `objValueBufferSize` → `objShapeTableCount` + `numStringSwitchImms`; header line 75, `SmallStringTableEntry` line 177 (same bits through `HERMES_FIRST_BITFIELD`), overflow line 213, order line 453 |
| `static_h` (`19c11fd5`) | not released | 30 | 100 | header identical to `260318099.0.9` |

RN → Hermes mapping (react-native tags): `v0.83.0` (`a98aa814`) `ProjectUtils.kt` uses V1 only if `hermesV1Enabled=true` (opt-in); `version.properties` `HERMES_VERSION_NAME=0.14.0`, `HERMES_V1_VERSION_NAME=250829098.0.4`. `v0.84.0` (`5693f609`): `HERMES_V1_ENABLED_FALLBACK = true` (V1 by default), `hermes-compiler` 250829098.0.7. `v0.86.0` (`a632f9ef`): same, `hermes-compiler` 250829098.0.14, legacy `0.17.0`. `v0.87.0`: only `HERMES_VERSION_NAME=250829098.0.16`. `v0.88.0`: `260318099.0.4`. `v0.89.1` (`83347d9d`): `260318099.0.9`.

Header fields up to `stringStorageSize` are at the same offsets in both lines: `magic` u64 @0, `version` u32 @8, `sourceHash` 20 B @12, `fileLength` @32, `globalCodeIndex` @36, `functionCount` @40, `stringKindCount` @44, `identifierCount` @48, `stringCount` @52, `overflowStringCount` @56, `stringStorageSize` @60. Segments are 4-byte aligned (`BYTECODE_ALIGNMENT = alignof(uint32_t)`). To reach the string table, a decoder must skip `functionCount` small function headers; their size was not checked. v0.1 does not decode HBC (§3.2: "Hermes decoding" is out), so only the magic matters now. Recognising the magic is enough to mark the entry as JS code (not analysed) and to byte-scan it.

Byte-scan consequence (§5.5): HBC string storage holds ASCII strings as single bytes, so the existing marker and PEM/base64 scans work on the raw bytes. Strings with any non-ASCII character are stored as UTF-16LE and are missed by an 8-bit scan. This matters only for markers with non-ASCII text, and none of the A.16 markers have any.

## Proposed values (not applied; owner decides)

1. **`libraries.yaml`, `npci-cl`** (enable the entry):
   ```yaml
   - name: npci-cl
     display: "NPCI UPI Common Library"
     kind: LIBRARY
     ecosystem: android
     packagePrefixes: ["org.npci.upi.security."]
     nativeLibs: ["libSecureComponent.so"]
     strings: []
     source: "NPCI UPI CL Specifications v1.7 (CLServices, Securecomponent-release-signed_{version}.aar); github.com/52-1ab/opensc 0a1fc880 secure_component.c:29 (JNI class org/npci/upi/security/pinactivitycomponent/OfflineNativeDefenderService); M0-11"
     licence: own
   ```
   Owner kind `LIBRARY` "NPCI CL" as in §5.1.7. A match on the native library alone (DEX renamed) is still a match: the JNI class name is fixed by the `.so`.

2. **`libraries.yaml`, `sqlcipher`**: add a `defaultsByMajor` block (data for the component note; no rule in v0.1):
   ```yaml
     defaultsByMajor:   # M0-11 Table F9-1; PRAGMAs can override
       "1": { kdf: PBKDF2-HMAC-SHA1,   iter: 4000,   cipher: AES-256-CBC, mac: none,        page: 1024 }
       "2": { kdf: PBKDF2-HMAC-SHA1,   iter: 4000,   cipher: AES-256-CBC, mac: HMAC-SHA1,   page: 1024 }
       "3": { kdf: PBKDF2-HMAC-SHA1,   iter: 64000,  cipher: AES-256-CBC, mac: HMAC-SHA1,   page: 1024 }
       "4": { kdf: PBKDF2-HMAC-SHA512, iter: 256000, cipher: AES-256-CBC, mac: HMAC-SHA512, page: 4096 }
       "5": { kdf: PBKDF2-HMAC-SHA512, iter: 256000, cipher: AES-256-GCM, mac: none,        page: 8192, status: rc }
   ```

3. **`native-fingerprints.yaml`**:
   ```yaml
   - { name: sqlcipher, regex: "(sqlcipher_export|SQLCipher)", version: null }   # unchanged
   - { name: sqlcipher-version, regex: "\\b([345]\\.\\d+\\.\\d+)(?:-rc\\.\\d+)? community\\b", version: 1, enabled: false }  # CIPHER_VERSION_NUMBER + " " + CIPHER_VERSION_BUILD: format not verified on a binary
   - { name: ring, regex: "/ring-(\\d+\\.\\d+\\.\\d+)/src/", version: 1, enabled: false }   # panic-location path; check on a real arm64 .so at M3
   - { name: cronet, regex: "libcronet\\.(\\d+\\.\\d+\\.\\d+\\.\\d+)\\.so", on: fileName, version: 1 }
   ```
   Keep `ring` and `sqlcipher-version` `enabled: false` until checked on a real binary (DESIGN already plans that check at M3). `ring_core_X_Y_Z_` is a symbol prefix and is not used (no symbol tables in v0.1).

4. **`pqcMarkers`**: add `"X25519Kyber768Draft00"` as a separate marker that only produces a component note ("pre-standard Kyber draft hybrid; not ML-KEM"). The existing `X25519MLKEM768` marker gives no version, so for Cronet the version (from the file name) decides "enabled by default" (≥ 133) or "present, off by default" (131–132). New data: `cronet: { pqDefaultOnFromChromium: 133 }`.

5. **`libraries.yaml`, `safetynet`**: add `shutDown: 2025-01-31` (source: Google `safetynet-api-clients` group post, 18 Nov 2024) so the `LIB-DEPRECATED` note can say "SafetyNet Attestation API stopped working on 31 Jan 2025".

6. **§5.7 / A.15, .NET layout** (new data, e.g. `frameworks.yaml` or `defaults.yaml`):
   ```yaml
   dotnetAssemblyStore:
     magic: "XABA"                 # u32 LE 0x41424158
     compressedMagic: "XALZ"       # u32 LE 0x5A4C4158
     entries:
       - { glob: "assemblies/assemblies*.blob", container: raw,        since: "net8" }
       - { glob: "lib/*/libassemblies.*.blob.so", container: elf-0x4000, since: "net9" }
       - { glob: "lib/*/libassembly-store.so",   container: elf-0x4000-or-symbol, since: "net10" }
       - { glob: "lib/*/lib_*.dll.so",           container: discrete,   since: "net9" }
       - { glob: "assemblies/*.dll",             container: discrete,   since: "xamarin" }
   ```
   The last glob (classic Xamarin, discrete `assemblies/*.dll`) is from the .NET 8 `AssembliesPath` and was not checked further.

7. **§5.5 / A.16, Hermes**: `hbcMagic: "C61FBC03C103191F"` (hex, file order) and `hbcDeltaMagic: "39E043FC3EFCE6E0"`. Do not check the version field (96, 98, 99 and 100 all exist). File extension is not required (`index.android.bundle` is HBC when the magic matches).

8. **A.18 HBC test file** (owner decision 18 Dec 2026): compile our own ≤ 20-line JS with Hermes **0.14.0** (tag `hermes-v0.14.0`, `7ad93ab3`; RN 0.83 default; `BytecodeVersion.h` line 23 `BYTECODE_VERSION = 96`, `BytecodeFileFormat.h` line 27 `MAGIC`, header `padding[19]` line 97). Licence: own (Apache-2.0); compiler MIT. Record the compiler version and file SHA-256 next to the file.

9. **Appendix G**: F9 and F10 answered on 18 Dec 2026 (M0-11); HBC test file = Hermes 0.14.0; ELF dynamic symbols allowed only for the .NET 11 `_assembly_store` signal. Residuals: `ring` path regex and SQLCipher version string not checked on a real binary; NPCI `services.CLServices` package path only from a search snippet.

## Open points

1. `ring`: no Rust toolchain on this machine, so the `/ring-<ver>/src/` panic path was not confirmed in a stripped Android `.so`. A build with `--remap-path-prefix` or `-Z location-detail=none` removes it. If the check fails at M3, report Rust `ring` as "not detectable by version strings" (not found).
2. ~~HBC test file version~~ **Decided 18 Dec 2026 by the owner: Hermes 0.14.0 (bytecode 96).** Building it needs the Hermes 0.14.x compiler (network at build time, outside the repo); the file is checked in once (≤ 200 KB).
3. NPCI CL: the package path `org.npci.upi.security.services.CLServices` comes from a search-result snippet of a Pithus report on BHIM. The page could not be opened (connection reset). The prefix `org.npci.upi.security.` is confirmed independently by `52-1ab/opensc`.
4. ~~.NET 11 `_assembly_store` symbol~~ **Decided 18 Dec 2026 by the owner: reading the ELF dynamic symbol table is allowed for this one framework signal only** (locate `_assembly_store` in `libassembly-store.so`). §5.6 "no symbol tables" stays for everything else; DESIGN §5.6/§5.7 need a one-line exception. Keep the `XABA` scan as fallback when the symbol is missing.
5. SQLCipher 5 is an rc. If it is released before the v0.1 freeze, re-check its defaults.
6. Cronet experimental options that could turn PQ off per app were not checked.

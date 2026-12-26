# Vendored protobuf definitions

`:proto` generates Kotlin-lite classes (`com.android.aapt`, `com.android.bundle`) from the files below.
They are kept **byte-identical** to their source (DESIGN Appendix A.13; owner decisions 17 Dec 2026, M0-02).
Each folder is its own proto source root because the files use bare imports.

| File | Source | Version / tag | Commit | Path in source | Licence | Header in file | SHA-256 |
|---|---|---|---|---|---|---|---|
| `aapt2/Resources.proto` | Google Maven `com.android.tools.build:aapt2-proto` (jar SHA-256 `b1831a9100faeb46aa353bac5b144518baea6eb69162658969e22e629f5f8f54`) | 9.5.3-16666295 (matches AGP 9.5.3) | — (AOSP aapt2 build 16666295) | `Resources.proto` (jar root) | Apache-2.0 | yes, AOSP 2016 | `c0df9eebb09dbd60ba29be7af55a11bee7b4ef5fc21d11d14e694a337d21e503` |
| `aapt2/Configuration.proto` | same jar | 9.5.3-16666295 | — | `Configuration.proto` | Apache-2.0 | yes, AOSP 2017 | `a51fca4be60094c8e895f6b49188d07af64ae4fc4c65134a07e5edd6830a067b` |
| `bundletool/commands.proto` | github.com/google/bundletool | 1.18.3 | `586a43a450712a1067f3d92cf7574dee68226302` | `src/main/proto/commands.proto` | Apache-2.0 (repo `LICENSE`) | none | `d2d63a5271d50305cf2c89e155ddd5c43ff88de5bd813ea49542b03d68c97356` |
| `bundletool/config.proto` | same | 1.18.3 | same | `src/main/proto/config.proto` | Apache-2.0 | none | `d8c3a05ce1aff7e22e7a958b0cf5986d66b00e302b7ec6ada966e30e475633fd` |
| `bundletool/device_targeting_config.proto` | same | 1.18.3 | same | `src/main/proto/device_targeting_config.proto` | Apache-2.0 | none | `ccab035d0002849c181cfe922caccf50f574e2624131ae3a121db7fabc151cd8` |
| `bundletool/targeting.proto` | same | 1.18.3 | same | `src/main/proto/targeting.proto` | Apache-2.0 | none | `47f3c2f7b26f6f1ad4e083b757e203f718f6062c4b7546beacd385546e51ed36` |
| `bundletool/LICENSE` | same | 1.18.3 | same | `LICENSE` | Apache-2.0 text | — | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |

Notes:
- The bundletool protos carry no licence header; the repository is Apache-2.0, whose text sits next to them in
  `bundletool/LICENSE`. Apache-2.0 does not require a per-file header, so the files are not edited.
- `targeting.proto` imports `google/protobuf/wrappers.proto`, a well-known type shipped inside `protobuf-javalite`.
- The aapt2 9.5.3 protos are newer than public AOSP `main` (added fields only; protobuf skips unknown fields).
- Fetched 16 Dec 2026 (protos, M0-02) and 17 Dec 2026 (`bundletool/LICENSE`, P04b).
- To update: replace a file, update its row here and in `NOTICE`, and rebuild `:proto`.

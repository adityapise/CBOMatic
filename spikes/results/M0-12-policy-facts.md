# M0-12: Policy facts F12, S5, S6, S12

Date: 2026-12-18. Method: primary sources only, read on 2026-12-18. The NIST PDFs were downloaded from nvlpubs.nist.gov and their text was extracted locally with `pdftotext -layout` (page numbers below are the printed page numbers). Quotes are verbatim; "…" marks a cut.

## Summary

| Fact | Answer | Changes design? |
|---|---|---|
| F12 seed | Conscrypt `OpenSSLRandom.engineSetSeed` **ignores** the seed (null check only). It is not even mixed in. The design's word "supplemental" is too weak. | yes: RNG-SEED-SUPPLEMENTAL text |
| F12 "Crypto" | Deprecated in Android N (API 24; apps targeting ≤ 23 still got it). **Removed in Android 9 (API 28)**: requesting it throws `NoSuchProviderException`. No target-SDK condition is stated for the removal. | yes: WEAK-SEEDED-RNG condition |
| S5 3DES | SP 800-131A r2: two-key TDEA encryption disallowed; three-key TDEA encryption disallowed after 31 Dec 2023; TDEA decryption legacy use. r3 draft: "Encryption using TDEA is disallowed." | none (matches WEAK-3DES-ENC and LEGACY) |
| S5 ECB | SP 800-131A **r3 initial public draft (Oct 2024)** Table 2: ECB "Disallowed for data encryption / Legacy use for decryption". r2 says nothing about ECB. | yes: WEAK-AES-ECB source |
| S5 PBKDF2 | OWASP: SHA-256 **600 000**; SHA-512 **220 000**; SHA-1 **1 400 000** (legacy only). | yes: per-PRF minimums (ASK OWNER) |
| S6 | Conscrypt accepts `PKCS7Padding` as the same padding as `PKCS5Padding` and applies it with the 16-byte AES block. RFC 8018 defines PKCS#5 padding for 8-octet blocks only; RFC 5652 §6.3 is the same rule for any block size k < 256 (= PKCS#7). | none (source for §5.2 row) |
| S12 PKCS#1 v1.5 | SP 800-131A r2 Table 5: non-SP 800-56B "PKCS1-v1_5 padding": "Deprecated through 2023 / Disallowed after 2023". | wording only |
| S12 GCM tags | SP 800-38D §5.2.1.2: t ∈ {128, 120, 112, 104, 96}; 64 or 32 only for certain applications, under Appendix C. No other value is allowed. | small text change |

## F12: Conscrypt seed semantics and the "Crypto" provider

**Conscrypt `OpenSSLRandom`** (Apache-2.0). Source: https://raw.githubusercontent.com/google/conscrypt/master/common/src/main/java/org/conscrypt/OpenSSLRandom.java (latest commit on the file: `6e29d195147e73f824ae3a7576f791eb4bb165df`, "Remove @hide annotations (#631)", 1 Mar 2019).

```java
/**
 * Implements {@link java.security.SecureRandom} using BoringSSL's RAND interface.
 */
@Internal
public final class OpenSSLRandom extends SecureRandomSpi implements Serializable {
    @Override
    protected void engineSetSeed(byte[] seed) {
        if (seed == null) {
            throw new NullPointerException("seed == null");
        }
    }

    @Override
    protected void engineNextBytes(byte[] bytes) {
        NativeCrypto.RAND_bytes(bytes);
    }
```

Reading of the code: the seed is checked for null and then dropped. All output comes from BoringSSL `RAND_bytes`. A constant seed therefore has **no effect** on output from `OpenSSLRandom`.

**Android Developers Blog**, "Security "Crypto" provider deprecated in Android N", 9 June 2016: https://android-developers.googleblog.com/2016/06/security-crypto-provider-deprecated-in.html
- "in Android N we are deprecating the implementation of the SHA1PRNG algorithm and the Crypto provider altogether."
- "The implementation of SHA1PRNG had a bug that made it deterministic if setSeed() was called before obtaining output."
- "This bug was used to derive a key by supplying a password as a seed, and then using the "random" output bytes for the key."
- Note 1: "we decided to still create the instance for apps targeting SDK version 23, the SDK version for Marshmallow, or less."
- Note 2: "when an instance of SHA1PRNG is requested and the provider is not specified we return an instance of OpenSSLRandom, which is a strong source of random numbers derived from OpenSSL."
- "our plan is to delete it completely in the future." (no version given)

**Android Developers, Cryptography guide**, section "Crypto provider" under "Deprecated functionality": https://developer.android.com/privacy-and-security/cryptography
- "As of Android 9 (API level 28), the Crypto Java Cryptography Architecture (JCA) provider has been removed."
- "If your app requests an instance of the Crypto provider, such as by calling the following method, a NoSuchProviderException occurs." Code: `SecureRandom.getInstance("SHA1PRNG", "Crypto")`.
- The page states no target-SDK condition for the removal.
- The Android 9 behavior-changes page for apps targeting 28 (https://developer.android.com/about/versions/pie/android-9.0-changes-28) does not mention the Crypto provider.

Combined answer:
- **Provider `"Crypto"` + constant seed.** Deterministic output (a key derived from the seed) is possible on devices **below API 28**. On API 24–27 only apps targeting ≤ 23 get it. On API 28+ the call throws.
- **`SHA1PRNG` without a provider, on API ≥ 24.** Returns `OpenSSLRandom`, which ignores the seed.
- **`new SecureRandom(seed)` / `setSeed` on the default provider.** Also `OpenSSLRandom`, so the seed is ignored. This holds on API 28+ (M0-09 shows Conscrypt as the default provider from API 28).

## S5: 3DES, ECB, PBKDF2

**NIST SP 800-131A Rev. 2** (March 2019), §2 "Encryption and Decryption Using Block Cipher Algorithms", Table 1 (p. 7): https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf
- Table 1 rows: "Two-key TDEA Encryption — Disallowed"; "Two-key TDEA Decryption — Legacy use"; "Three-key TDEA Encryption — Deprecated through 2023, Disallowed after 2023"; "Three-key TDEA Decryption — Legacy use".
- "Encryption using two-key TDEA is disallowed."
- "Decryption using two-key TDEA is allowed for legacy use using the modes of operation specified in SP 800-38A."
- "After December 31, 2023, three-key TDEA is disallowed for encryption unless specifically allowed by other NIST guidance."
- "Decryption using three-key TDEA is allowed for legacy use."

**NIST SP 800-131A Rev. 3, initial public draft** (October 2024): https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar3.ipd.pdf
- §2.1 (lines 273–275): "TDEA: Encryption using TDEA is disallowed. Decryption using TDEA is allowed for legacy use."
- §2.2, Table 2 "Approval status of the block cipher modes of operation for AES encryption and decryption" (p. 6–7): "SP 800-38A | ECB | Disallowed for data encryption, Legacy use for decryption".
- Lines 294–298: "The ECB mode is disallowed for encrypting secret data but is allowed for legacy use (i.e., to decrypt data that has been encrypted prior to the publication of this revision of SP 800-131A). However, NIST Internal Report (IR ) 8459 discusses applications for which the ECB mode remains acceptable for non-confidentiality purposes (i.e., challenge-response protocols and initialization vector [IV] generation) [NIST IR 8459]."
- Table 8, HMAC-hash in two-step KDMs (lines 641–644): "The use of SHA-1 and the 224-bit hash functions (i.e., SHA-224, SHA-512/224, and SHA3-224) for two-step key derivation using HMAC is deprecated through December 31, 2030, and allowed for legacy use thereafter."
- **Status:** this is a draft. I did not check whether a final Rev. 3 has been published. Re-check before release (REL).

**SP 800-131A Rev. 2, §9 "Hash Functions"**, on SHA-1: "For non-digital-signature applications, the use of SHA-1 is acceptable for applications that do not require collision resistance."

**OWASP Password Storage Cheat Sheet**, section "PBKDF2": https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html (no revision date shown on the page; read 2026-12-18)
- "PBKDF2-HMAC-SHA256: 600,000 iterations (recommended)"
- "PBKDF2-HMAC-SHA512: 220,000 iterations"
- "PBKDF2-HMAC-SHA1: 1,400,000 iterations — legacy only, do not select for new systems."
- "If FIPS-140 compliance is required, use PBKDF2 with a work factor of 600,000 or more and set with an internal hash function of HMAC-SHA-256."

## S6: JCA "PKCS5Padding" on AES is PKCS#7 padding

**Conscrypt** (Android's default JCA provider from API 28, M0-09), Apache-2.0:
- https://raw.githubusercontent.com/google/conscrypt/master/common/src/main/java/org/conscrypt/OpenSSLEvpCipherAES.java

```java
private static final int AES_BLOCK_SIZE = 16;

protected void engineSetPadding(String paddingStr) throws NoSuchPaddingException {
    String upperPaddingStr = paddingStr.toUpperCase(Locale.US);
    if (upperPaddingStr.equals("NOPADDING")) {
        padding = Padding.NOPADDING;
    } else if (upperPaddingStr.equals("PKCS5PADDING")
               || upperPaddingStr.equals("PKCS7PADDING")) {
        padding = Padding.PKCS5PADDING;
    } else {
        throw new NoSuchPaddingException("No such padding: " + paddingStr);
    }
}
```

- https://raw.githubusercontent.com/google/conscrypt/master/common/src/main/java/org/conscrypt/OpenSSLEvpCipher.java (`enum Padding { NOPADDING, PKCS5PADDING, }`; in `engineInitInternal`):

```java
// OpenSSL only supports PKCS5 Padding.
NativeCrypto.EVP_CIPHER_CTX_set_padding(cipherCtx, padding == Padding.PKCS5PADDING);
modeBlockSize = NativeCrypto.EVP_CIPHER_CTX_block_size(cipherCtx);
```

**RFC 8018** (PKCS #5 v2.1), §6.1.1 step 4: https://www.rfc-editor.org/rfc/rfc8018#section-6.1.1
- "where the padding string PS consists of 8-(||M|| mod 8) octets each with value 8-(||M|| mod 8)."

**RFC 5652** (CMS, the PKCS #7 successor), §6.3: https://www.rfc-editor.org/rfc/rfc5652#section-6.3
- "the input shall be padded at the trailing end with k-(lth mod k) octets all having value k-(lth mod k), where lth is …"
- "This padding method is well defined if and only if k is less than 256."

Answer: PKCS#5 padding (RFC 8018) is defined for 8-octet blocks only. With AES (k = 16), the JCA name "PKCS5Padding" means the RFC 5652 §6.3 rule with k = 16, which is PKCS#7 padding. Conscrypt treats both names the same and pads at the cipher's 16-byte block size. The §5.2 row `AES/CBC/PKCS5Padding` → padding `pkcs7` is correct.

## S12: PKCS#1 v1.5 key transport and GCM tag lengths

**NIST SP 800-131A Rev. 2**, §6 "Key Agreement and Key Transport Using RSA", Table 5 "Approval Status for the RSA-based Key Agreement and Key Transport Schemes" (p. 15):
- Row: "Non-SP 800-56B-compliant | PKCS1-v1_5 padding | Deprecated through 2023, Disallowed after 2023".
- "Effective as of the final publication of this revision of SP 800-131A, uses of PKCS 1, version 1.5 and other RSA key-agreement or key-transport schemes that are not compliant with SP 800-56B are deprecated."
- "After December 31, 2023, the use of PKCS1-v 1_5 padding scheme is disallowed."

**NIST SP 800-38D** (GCM), §5.2.1.2 "Output Data" (p. 8–9): https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf
- "In general, t may be any one of the following five values: 128, 120, 112, 104, or 96. For certain applications, t may be 64 or 32; guidance for the use of these two tag lengths, including requirements on the length of the input data and the lifetime of the key in these cases, is given in Appendix C."
- "An implementation shall not support values for t that are different from the seven choices in the preceding paragraph."
- Appendix C "Requirements and Guidelines for Using Short Tags": "For some voice or video applications, short authentication tags can be appropriate."

## Proposed design changes (owner decides; I did not edit DESIGN)

1. **§7.3 / A.4 RNG-SEED-SUPPLEMENTAL**: the message changes from "constant seed is supplemental on Android ≥ 7; remove it" to "Android's default SecureRandom (Conscrypt OpenSSLRandom; also SHA1PRNG without a provider on Android 7+) ignores setSeed: the constant seed has no effect. Remove it." Source: Conscrypt `OpenSSLRandom.engineSetSeed` + blog Note 2.
2. **§7.3 / A.4 WEAK-SEEDED-RNG**: add `input.minSdk: {lt: 28}` to the `provider: Crypto` branch. With minSdk ≥ 28 the call cannot succeed (`NoSuchProviderException`). Then fire a new INFO note `RNG-CRYPTO-PROVIDER-REMOVED` ("the Crypto provider was removed in Android 9; this call throws") or drop it; **ASK OWNER**. Sources: blog 2016 + Android Cryptography guide. Also change the source column from "Android Developers Blog 2016 (M0 F12)" to both URLs.
3. **§7.3 WEAK-AES-ECB**: source "SP 800-38A" → "SP 800-131A r3 ipd §2.2 Table 2 (draft, Oct 2024): ECB disallowed for data encryption". Keep a REL item to re-check whether r3 is final.
4. **§7.3 LEGACY-SHA1-KDF**: the message "SHA-1 disallowed after 2030 for FIPS modules" does not match the draft. The draft says HMAC with SHA-1 for key derivation is "deprecated through December 31, 2030, and allowed for legacy use thereafter". Proposed message: "SHA-1 in HMAC/KDF: deprecated through 2030, legacy use after (SP 800-131A r3 ipd, draft)".
5. **A.4 params / Appendix I #16, PBKDF2 (ASK OWNER)**: OWASP now gives one value per PRF. Options:
   - **(a)** keep a single `pbkdf2MinIterations: 600000` (correct for SHA-256; too strict for SHA-512 at 220 000; too loose for SHA-1, which LEGACY-SHA1-KDF covers anyway);
   - **(b)** three params `pbkdf2MinIterationsSha1: 1400000`, `pbkdf2MinIterationsSha256: 600000`, `pbkdf2MinIterationsSha512: 220000`, with WEAK-PBKDF-ITER and KDF-OK matching on `digest`.

   My recommendation is (b): a SHA-512 app at 300 000 would otherwise wrongly get WEAK_NOW. Appendix I #16 then says "OWASP Password Storage Cheat Sheet, read 2026-12-18".
6. **§7.3 WEAK-GCM-TAG message**: SP 800-38D allows 64 and 32 bits only for certain applications under Appendix C limits, so add "(SP 800-38D allows 32/64 only under Appendix C limits)". Optional new check: a tag length outside {32, 64, 96, 104, 112, 120, 128} gives WEAK-GCM-TAG with the reason "not an SP 800-38D tag length". Low priority.
7. **§7.3 WEAK-RSA-PKCS1V15-ENC**: the source column becomes "SP 800-131A r2 §6 Table 5: PKCS1-v1_5 padding disallowed after 2023". The design's wording already matches.
8. **§5.2 row `AES/CBC/PKCS5Padding`**: replace "(M0 S6 for the source)" with "(RFC 5652 §6.3 with k = 16; RFC 8018 §6.1.1 defines 8-octet blocks only; Conscrypt `OpenSSLEvpCipherAES` treats PKCS5/PKCS7 the same, M0-12)". **No change for P09.**
9. **Appendix G**: mark F12, S5, S6, S12 "Answered 18 Dec 2026 (M0-12)".

## Open points
- SP 800-131A Rev. 3 is a draft in what I read. Re-check at REL whether it is final, and whether ECB, TDEA and SHA-1 wording changed.
- The OWASP page shows no revision date. The values were read on 2026-12-18.

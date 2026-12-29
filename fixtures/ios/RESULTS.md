# CryptoProbe results

Measured on 2026-12-28 on the first three builds, against [ANSWERS.md](ANSWERS.md). **One small test app proves what
is possible, not how often it works in real apps.**

| Build | Xcode, iOS SDK | Deployment target | Import format | Symbols: shipped app / dSYM |
|---|---|---|---|---|
| A | 26.6, 26.5 | 13.0 | `LC_DYLD_INFO_ONLY` (bind and lazy bind) | 254 / 434 |
| B | 26.6, 26.5 | 15.0 | `LC_DYLD_CHAINED_FIXUPS` | 241 / 397 |
| C | 27.1, 27.1 | 15.0 | `LC_DYLD_CHAINED_FIXUPS` | 238 / 367 |

All three built without a change, are arm64 with `cryptid 0`, and are stripped (`_CPNeverCalledKept` is in each dSYM
and in no shipped symbol table). Tools: the build's own `nm`, `dyld_info`, `strings` and `swift-demangle` text, and
`llvm-objdump` from Android NDK 28.2. Addresses below are for the app binary unless "ProbeKit" is said; where only one
address is given it is the same in A, B and C.

## Answer key, row by row

"Yes" means the row's expected level was found in that build.

| id | A | B | C | evidence |
|---|---|---|---|---|
| C01 | yes | yes | yes | `bl _CCCrypt` at `0x100004070`: `w0=0 w1=0 w2=1 w4=0x20` |
| C02 | yes | yes | yes | `bl _CCCrypt` at `0x10000419c`: `w0=0 w1=1 w2=3 w4=8` |
| C03 | yes | yes | yes | `bl _CCCrypt` at `0x100004274`: `cset w1, ne` and `csel x4, x8, x19, ne` |
| C04 | yes | yes | yes | `bl _CCCryptorCreate` at `0x100004324`: `w0=0 w1=2 w2=1 w4=0x18` |
| C05 | yes | yes | yes | `bl _CCCryptorCreate` at `0x10000442c`: `w0=0 w1=4 w2=0 w4=0x10` |
| C06 | yes | yes | yes | `bl _CC_MD5` at `0x1000044dc` |
| C07 | yes | yes | yes | `bl _CC_SHA1` at `0x100004548` |
| C08 | yes | yes | yes | `bl _CCHmac` at `0x1000045cc`: `w0=2 w2=0x20` |
| C09 | yes | yes | yes | `bl _CCKeyDerivationPBKDF` at `0x100004660`: `w0=2 w5=3 w6=0x3e8`, `[sp]=0x20` |
| C10 | yes | yes | yes | `bl _SecKeyCreateRandomKey` at `0x100004758` (A), `0x100004734` (B, C) |
| C11 | yes | yes | yes | `bl _SecKeyCreateRandomKey` at `0x10000487c` (A), `0x100004834` (B, C) |
| S01 | yes | yes | yes | `bl AES.GCM.seal` (B: `0x100008218`), `bl SymmetricKeySize.bits256` just before the key |
| S02 | yes | yes | yes | `bl ChaChaPoly.seal` (B: `0x100008484`), same `bits256` getter |
| S03 | yes | yes | yes | `bl` `init(compactRepresentable:)`, `signature(for:)`, `isValidSignature` (B: `0x100008678`, `0x1000086c0`, `0x10000875c`) |
| S04 | yes | yes | yes | `bl Curve25519.KeyAgreement.PrivateKey()` and `sharedSecretFromKeyAgreement` (B: `0x100008930`, `0x100008958`) |
| S05 | yes, generic | yes, generic | yes, generic | `bl SHA256` metadata accessor (B: `0x100008ab8`), then `bl HashFunction` init and finalize |
| S06 | yes, generic | yes, generic | yes, generic | `bl Insecure.MD5` metadata accessor (B: `0x100008ce4`), then `bl HashFunction` init (`0x100008da8`) and finalize |
| S07 | yes | yes | yes | weak imports; `bl` `MLKEM768.PrivateKey()`, `encapsulate`, `decapsulate` (B: `0x100009164`, `0x100009210`, `0x100009278`) |
| S08 | yes | yes | yes | weak imports; `bl` `MLDSA65.PrivateKey()`, `signature(for:)`, `isValidSignature` (B: `0x100009400`, `0x100009438`, `0x100009504`) |
| S09 | yes | yes | yes | weak imports; `bl` `generate`, `encapsulate`, `decapsulate` of X-Wing (B: `0x10000964c`, `0x1000096f4`, `0x10000974c`) |
| F01 | yes | yes | yes | ProbeKit `bl _CC_SHA384` at `0x4404` (A), `0x440c` (B), `0x44a8` (C) |
| F02 | yes | yes | yes | ProbeKit `bl _CCCrypt` at `0x46ac` (A), `0x46b4` (B), `0x4750` (C): `w0=0 w1=0 w2=3 w4=0x10` |
| F03 | yes | yes | yes | ProbeKit `bl HMAC.authenticationCode` (B: `0x4a50`); `SHA384` metadata accessor before it (`0x4a1c`) |
| T01 | yes (trap) | yes (trap) | yes (trap) | class `DESHelper` and selector `encrypt:` survive; its code calls no crypto function |
| T02 | yes (trap) | yes (trap) | yes (trap) | `DES/ECB` is in `__cstring`; no instruction loads it |
| T03 | yes (trap) | yes (trap) | yes (trap) | one instruction, `b _CC_SHA512`, at `0x1000048f8` (A), `0x1000048b0` (B, C); nothing branches to it |
| T04 | yes | yes | yes | no `_CC_SHA224` import or symbol; the linker map lists the function as `<<dead>>` |
| T05 | yes (trap) | yes (trap) | yes (trap) | class name `BlowfishVault` survives; no crypto call |
| P01 | yes | yes | yes | see "Info.plist" |
| P02 | yes | yes | yes | see "Info.plist" |

No row was wrong. Three imprecisions in the text around the rows are noted under "Corrections" in ANSWERS.md.

## Imports

- `CC*` and `CC_*` come from `/usr/lib/libSystem.B.dylib` (there is no separate CommonCrypto library), `Sec*` and
  `kSecAttr*` from Security, `_$s9CryptoKit…` from CryptoKit, `_$s8ProbeKit…` from `@rpath/ProbeKit.framework`.
- A uses opcode bind tables (`LC_DYLD_INFO_ONLY`, function pointers in `__la_symbol_ptr` and `__got`). B and C use
  chained fixups (everything in `__got`). `__stubs` calls work the same way on top of both.
- The post-quantum symbols are weak imports in all three (they need iOS 26, the targets are 13 and 15).
- Every row that uses crypto left an import. The only call that left none is T04, which was removed. What left no
  import of its own is the source method `hash(data:)` (S05, S06): only `HashFunction`'s generic `init`, `update` and
  `finalize` are imported, shared by SHA-256 and MD5. The `update` calls sit in one helper that the compiler merged for
  both hashes, so they cannot be given to one of them.
- **The symbol table is not enough.** ProbeKit's symbol table has no CryptoKit import in any build (the framework is
  stripped with `strip -T`). For A, `nm` still prints 11, because it adds names from the bind data; it does not do so
  for chained fixups. The bind data in `dyld_info` has them in all three. In the app binary the symbol table still has
  them.
- Differences between the builds: C does not import three type descriptors (`…VMn`) that A and B do; A's ProbeKit
  imports one metadata accessor more (and calls it). C has two `HashFunction.update` call sites where A and B have
  three. No other crypto call differs in number.

The full lists are in the appendix.

## Names that survive stripping

| Kind | In A, B and C | Gone |
|---|---|---|
| Objective-C classes | `CPCommonCrypto`, `CPKeys`, `DESHelper` | |
| Selectors | `aesCbc` … `pbkdf2`, `rsa1024`, `ecP256`, `encrypt:` | |
| Swift classes | `_TtC11CryptoProbe14ViewController`, `…11AppDelegate`, `…13SceneDelegate`, `…13BlowfishVault` | |
| Swift other types | `ProbeKit` (public, in the framework) | enums `SwiftCrypto`, `PostQuantum` |
| Stored property names | `probes`, `output` (`__swift5_reflstr`) | |
| Swift functions | ProbeKit's public functions, by their exported names | app functions such as `aesGcm`, `mlkem768`; `BlowfishVault.seal` |
| C functions and variables | | `CPNeverCalledKept`, `CPUnusedTransform`, `Hex` |
| Text | `DES/ECB`, `cryptoprobe-test` | |

Do the traps look like crypto? T01: yes, by class and selector name. T02: yes, by the string. T03: yes, completely: a
real import and a real call site; only the lack of any caller shows that it is dead, and that is not proof, because
Objective-C methods and Swift closures are also never called directly. T04: no, it is really gone. T05: yes, by class
name only.

## Call arguments

The values are the same in all three builds. "Back" is how many instructions before the `bl` the value is set
(1 = the instruction directly before).

| id | values (argument: back) | constant? |
|---|---|---|
| C01 | op 0: 5, alg 0: 4, options 1: 3, keyLength 32: 2 | all |
| C02 | op 0: 6, alg 1: 5, options 3: 4, keyLength 8: 3 | all |
| C03 | op 0: 3, options 1: 2; alg `cset w1, ne`: 15; keyLength `csel x4, x8, x19, ne`: 13 | alg and keyLength no |
| C04 | op 0: 4, alg 2: 3, options 1: 2, keyLength 24: 1 | all |
| C05 | op 0: 5, alg 4: 4, options 0: 3, keyLength 16: 2 | all |
| C08 | alg 2: 3, keyLength 32: 2 | all |
| C09 | alg 2: 5, passwordLen 16: 4, saltLen 16: 3, prf 3: 2, rounds 1000: 1, derivedKeyLen 32: 11 (stored at `[sp]`) | all |
| F02 | op 0: 7, alg 0: 6, options 3: 5, keyLength 16: 3 | all four; the input length comes from memory |

**The run-time choice (C03)** has no branch: `bl _arc4random_uniform`, `cmp w0, #0`, `cset w1, ne` (algorithm 0 or 1),
`mov w8, #8`, `csel x4, x8, x19, ne` (key length 8 or 16). The 16 was put into the callee-saved register `x19`
25 instructions before the call, before three other calls. A reader must answer "unknown". The two candidates can be
seen, but reporting one of them would be a guess.

**Security keys (C10, C11).** The only arguments are a dictionary and an error pointer. Type and size can still be
followed by hand: the key type is loaded from the imported constant `_kSecAttrKeyTypeRSA` or
`_kSecAttrKeyTypeECSECPrimeRandom`; the size is, in A, `mov w2, #0x400` (C11: `#0x100`) before `numberWithInt:`, and
in B and C a constant number object in `__objc_intobj` holding 1024 or 256.

**AES-GCM and ChaChaPoly (S01, S02).** The key size is visible as a call to the imported getter
`SymmetricKeySize.bits256` just before `SymmetricKey(size:)`.

### Without the dSYM

**Yes for this app.** A reader that uses only the shipped binaries found the same call sites (18 in the app, counting
T03's tail jump, and 2 in ProbeKit, in each build) and the same constants as the view with dSYM names:

1. Read the bind data (bind and lazy-bind opcodes, or chained fixups) into "pointer address → symbol, library".
2. Read each entry of `__stubs`: it loads one of those pointers and branches. No stub stayed unresolved. The symbol
   table is not a substitute (see ProbeKit above).
3. Find `bl` **and** `b` to these stubs in `__text`. A search for `bl` alone misses T03.
4. Take function starts from `LC_FUNCTION_STARTS`, and look back from the call for `mov` into `w0`–`w7` and stores to
   `[sp]`.
5. Names, if wanted: the Objective-C class list and method lists give class, selector and code address for all nine
   CommonCrypto, both key and the trap method, in all three builds. With chained fixups the pointers must be decoded
   first; `llvm-objdump` 19 prints these method lists only for A. Swift functions in the app get no name.

**What would break it in real apps** (general knowledge of the platform; this app does not test it):

- a wrapper function: the constants become parameters, and the call to the wrapper may be a direct call, an
  `objc_msgSend` or a closure;
- values from globals, object fields, files or a server; values that differ by branch;
- constants set long before, kept in callee-saved registers or on the stack across other calls (C03 shows the start of
  this);
- argument setup moved into compiler-made helper functions (outlining), or functions inlined and merged, so one call
  site serves several sources;
- calls through function pointers or `dlsym`;
- crypto linked into the app (OpenSSL, BoringSSL, own code): there is no import to start from;
- arm64e stubs (`__auth_stubs`), which are a different sequence;
- App Store files: `cryptid` 1 encrypts the code, so no call site can be read at all.

## Info.plist

The built `Info.plist` is a binary property list (`bplist00`) in all three, and both entries are unchanged in it:

- P01: `NSAppTransportSecurity` > `NSExceptionDomains` > `legacy.example.com`:
  `NSExceptionAllowsInsecureHTTPLoads` true, `NSExceptionMinimumTLSVersion` `TLSv1.0`.
- P02: `NSAppTransportSecurity` > `NSPinnedDomains` > `api.example.com`: `NSIncludesSubdomains` false, one
  `NSPinnedLeafIdentities` entry, `SPKI-SHA256-BASE64` of 32 zero bytes.

## What this means for a static reader

**Reading the binary**

- Read both bind formats. Take imports from the bind data, never only from the symbol table.
- Scan every binary in the bundle, frameworks included.
- Check `cryptid`; if set, report the code as not readable.
- Decode chained pointers before following Objective-C metadata.

**Imports and calls**

- Treat `bl` and `b` to a stub as call sites. Weak imports count.
- An import without a call site is "imported", not "called". `kSecAttr*` constants and type descriptors are data.
- For `HashFunction`, `HMAC` and other generics, take the algorithm from the type metadata or conformance symbol in the
  same function. If a function names two hashes, or none, the algorithm is unknown. Merged helpers belong to no one.

**Names**

- Class, selector and type names are hints only, never a finding: three of the five traps look like crypto by name or
  text, and no dead function can be proved dead.
- Do not expect Swift function or enum names in an app binary.

**Call arguments**

- Read `w0`–`w7` and the stack slots (`CCKeyDerivationPBKDF`'s derived key length is on the stack).
- Accept a value only if every path to the call sets the same constant. Report **unknown** for: `cset`, `csel` and
  other choices; values loaded from memory or from parameters; a register set before an earlier call that the reader
  does not follow; anything behind a branch it does not analyse.
- Security key type and size need the dictionary to be followed; until then report unknown.
- These results come from one app built three ways, with each call in its own small function. That is the easiest
  case there is.

## Appendix: crypto imports

From `dyld_info`; the second line of a Swift symbol is the output of `swift-demangle`. "only A" and so on marks a
symbol that not every build imports.

### CryptoProbe: 81 (A), 81 (B), 78 (C) crypto imports

```
CryptoKit    _$s9CryptoKit03ChaC4PolyO4seal_5using5nonceAC9SealedBoxVx_AA12SymmetricKeyVAC5NonceVSgtK10Foundation12DataProtocolRzlFZ
               = static CryptoKit.ChaChaPoly.seal<A where A: Foundation.DataProtocol>(_: A, using: CryptoKit.SymmetricKey, nonce: CryptoKit.ChaChaPoly.Nonce?) throws -> CryptoKit.ChaChaPoly.SealedBox
CryptoKit    _$s9CryptoKit03ChaC4PolyO5NonceVMa
               = type metadata accessor for CryptoKit.ChaChaPoly.Nonce
CryptoKit    _$s9CryptoKit03ChaC4PolyO5NonceVMn
               = nominal type descriptor for CryptoKit.ChaChaPoly.Nonce
CryptoKit    _$s9CryptoKit03ChaC4PolyO9SealedBoxV3tag10Foundation4DataVvg
               = CryptoKit.ChaChaPoly.SealedBox.tag.getter : Foundation.Data
CryptoKit    _$s9CryptoKit10Curve25519O12KeyAgreementO06PublicD0VMa
               = type metadata accessor for CryptoKit.Curve25519.KeyAgreement.PublicKey
CryptoKit    _$s9CryptoKit10Curve25519O12KeyAgreementO07PrivateD0V016sharedSecretFromdE04withAA06SharedH0VAE06PublicD0V_tKF
               = CryptoKit.Curve25519.KeyAgreement.PrivateKey.sharedSecretFromKeyAgreement(with: CryptoKit.Curve25519.KeyAgreement.PublicKey) throws -> CryptoKit.SharedSecret
CryptoKit    _$s9CryptoKit10Curve25519O12KeyAgreementO07PrivateD0V06publicD0AE06PublicD0Vvg
               = CryptoKit.Curve25519.KeyAgreement.PrivateKey.publicKey.getter : CryptoKit.Curve25519.KeyAgreement.PublicKey
CryptoKit    _$s9CryptoKit10Curve25519O12KeyAgreementO07PrivateD0VAGycfC
               = CryptoKit.Curve25519.KeyAgreement.PrivateKey.init() -> CryptoKit.Curve25519.KeyAgreement.PrivateKey
CryptoKit    _$s9CryptoKit10Curve25519O12KeyAgreementO07PrivateD0VMa
               = type metadata accessor for CryptoKit.Curve25519.KeyAgreement.PrivateKey
CryptoKit    _$s9CryptoKit12HashFunctionP6update13bufferPointerySW_tFTj
               = dispatch thunk of CryptoKit.HashFunction.update(bufferPointer: Swift.UnsafeRawBufferPointer) -> ()
CryptoKit    _$s9CryptoKit12HashFunctionP8finalize6DigestQzyFTj
               = dispatch thunk of CryptoKit.HashFunction.finalize() -> A.Digest
CryptoKit    _$s9CryptoKit12HashFunctionPxycfCTj
               = dispatch thunk of CryptoKit.HashFunction.init() -> A
CryptoKit    _$s9CryptoKit12SHA256DigestVMa
               = type metadata accessor for CryptoKit.SHA256Digest
CryptoKit    _$s9CryptoKit12SHA256DigestVSTAAMc
               = protocol conformance descriptor for CryptoKit.SHA256Digest : Swift.Sequence in CryptoKit
CryptoKit    _$s9CryptoKit12SharedSecretV15withUnsafeBytesyxxSWKXEKlF
               = CryptoKit.SharedSecret.withUnsafeBytes<A>((Swift.UnsafeRawBufferPointer) throws -> A) throws -> A
CryptoKit    _$s9CryptoKit12SharedSecretVMa
               = type metadata accessor for CryptoKit.SharedSecret
CryptoKit    _$s9CryptoKit12SharedSecretVMn  (only A, B)
               = nominal type descriptor for CryptoKit.SharedSecret
CryptoKit    _$s9CryptoKit12SymmetricKeyV2eeoiySbAC_ACtFZ
               = static CryptoKit.SymmetricKey.== infix(CryptoKit.SymmetricKey, CryptoKit.SymmetricKey) -> Swift.Bool
CryptoKit    _$s9CryptoKit12SymmetricKeyV4sizeAcA0cD4SizeV_tcfC
               = CryptoKit.SymmetricKey.init(size: CryptoKit.SymmetricKeySize) -> CryptoKit.SymmetricKey
CryptoKit    _$s9CryptoKit12SymmetricKeyVMa
               = type metadata accessor for CryptoKit.SymmetricKey
CryptoKit    _$s9CryptoKit16SymmetricKeySizeV7bits256ACvgZ
               = static CryptoKit.SymmetricKeySize.bits256.getter : CryptoKit.SymmetricKeySize
CryptoKit    _$s9CryptoKit16SymmetricKeySizeVMa
               = type metadata accessor for CryptoKit.SymmetricKeySize
CryptoKit    _$s9CryptoKit19XWingMLKEM768X25519O10PrivateKeyV06publicG0AC06PublicG0Vvg [weak]
               = CryptoKit.XWingMLKEM768X25519.PrivateKey.publicKey.getter : CryptoKit.XWingMLKEM768X25519.PublicKey
CryptoKit    _$s9CryptoKit19XWingMLKEM768X25519O10PrivateKeyV11decapsulateyAA09SymmetricG0V10Foundation4DataVKF [weak]
               = CryptoKit.XWingMLKEM768X25519.PrivateKey.decapsulate(Foundation.Data) throws -> CryptoKit.SymmetricKey
CryptoKit    _$s9CryptoKit19XWingMLKEM768X25519O10PrivateKeyV8generateAEyKFZ [weak]
               = static CryptoKit.XWingMLKEM768X25519.PrivateKey.generate() throws -> CryptoKit.XWingMLKEM768X25519.PrivateKey
CryptoKit    _$s9CryptoKit19XWingMLKEM768X25519O10PrivateKeyVMa [weak]
               = type metadata accessor for CryptoKit.XWingMLKEM768X25519.PrivateKey
CryptoKit    _$s9CryptoKit19XWingMLKEM768X25519O9PublicKeyV11encapsulateAA3KEMO19EncapsulationResultVyKF [weak]
               = CryptoKit.XWingMLKEM768X25519.PublicKey.encapsulate() throws -> CryptoKit.KEM.EncapsulationResult
CryptoKit    _$s9CryptoKit19XWingMLKEM768X25519O9PublicKeyVMa [weak]
               = type metadata accessor for CryptoKit.XWingMLKEM768X25519.PublicKey
CryptoKit    _$s9CryptoKit3AESO3GCMO4seal_5using5nonceAE9SealedBoxVx_AA12SymmetricKeyVAE5NonceVSgtK10Foundation12DataProtocolRzlFZ
               = static CryptoKit.AES.GCM.seal<A where A: Foundation.DataProtocol>(_: A, using: CryptoKit.SymmetricKey, nonce: CryptoKit.AES.GCM.Nonce?) throws -> CryptoKit.AES.GCM.SealedBox
CryptoKit    _$s9CryptoKit3AESO3GCMO5NonceVMa
               = type metadata accessor for CryptoKit.AES.GCM.Nonce
CryptoKit    _$s9CryptoKit3AESO3GCMO5NonceVMn
               = nominal type descriptor for CryptoKit.AES.GCM.Nonce
CryptoKit    _$s9CryptoKit3AESO3GCMO9SealedBoxV3tag10Foundation4DataVvg
               = CryptoKit.AES.GCM.SealedBox.tag.getter : Foundation.Data
CryptoKit    _$s9CryptoKit3AESO3GCMO9SealedBoxVMa
               = type metadata accessor for CryptoKit.AES.GCM.SealedBox
CryptoKit    _$s9CryptoKit3AESO3GCMO9SealedBoxVMn  (only A, B)
               = nominal type descriptor for CryptoKit.AES.GCM.SealedBox
CryptoKit    _$s9CryptoKit3KEMO19EncapsulationResultV12encapsulated10Foundation4DataVvg [weak]
               = CryptoKit.KEM.EncapsulationResult.encapsulated.getter : Foundation.Data
CryptoKit    _$s9CryptoKit3KEMO19EncapsulationResultV12sharedSecretAA12SymmetricKeyVvg [weak]
               = CryptoKit.KEM.EncapsulationResult.sharedSecret.getter : CryptoKit.SymmetricKey
CryptoKit    _$s9CryptoKit3KEMO19EncapsulationResultVMa [weak]
               = type metadata accessor for CryptoKit.KEM.EncapsulationResult
CryptoKit    _$s9CryptoKit4P256O7SigningO10PrivateKeyV06publicF0AE06PublicF0Vvg
               = CryptoKit.P256.Signing.PrivateKey.publicKey.getter : CryptoKit.P256.Signing.PublicKey
CryptoKit    _$s9CryptoKit4P256O7SigningO10PrivateKeyV20compactRepresentableAGSb_tcfC
               = CryptoKit.P256.Signing.PrivateKey.init(compactRepresentable: Swift.Bool) -> CryptoKit.P256.Signing.PrivateKey
CryptoKit    _$s9CryptoKit4P256O7SigningO10PrivateKeyV9signature3forAE14ECDSASignatureVx_tK10Foundation12DataProtocolRzlF
               = CryptoKit.P256.Signing.PrivateKey.signature<A where A: Foundation.DataProtocol>(for: A) throws -> CryptoKit.P256.Signing.ECDSASignature
CryptoKit    _$s9CryptoKit4P256O7SigningO10PrivateKeyVMa
               = type metadata accessor for CryptoKit.P256.Signing.PrivateKey
CryptoKit    _$s9CryptoKit4P256O7SigningO14ECDSASignatureVMa
               = type metadata accessor for CryptoKit.P256.Signing.ECDSASignature
CryptoKit    _$s9CryptoKit4P256O7SigningO14ECDSASignatureVMn  (only A, B)
               = nominal type descriptor for CryptoKit.P256.Signing.ECDSASignature
CryptoKit    _$s9CryptoKit4P256O7SigningO9PublicKeyV16isValidSignature_3forSbAE14ECDSASignatureV_xt10Foundation12DataProtocolRzlF
               = CryptoKit.P256.Signing.PublicKey.isValidSignature<A where A: Foundation.DataProtocol>(_: CryptoKit.P256.Signing.ECDSASignature, for: A) -> Swift.Bool
CryptoKit    _$s9CryptoKit4P256O7SigningO9PublicKeyVMa
               = type metadata accessor for CryptoKit.P256.Signing.PublicKey
CryptoKit    _$s9CryptoKit6SHA256VAA12HashFunctionAAMc
               = protocol conformance descriptor for CryptoKit.SHA256 : CryptoKit.HashFunction in CryptoKit
CryptoKit    _$s9CryptoKit6SHA256VMa
               = type metadata accessor for CryptoKit.SHA256
CryptoKit    _$s9CryptoKit7MLDSA65O10PrivateKeyV06publicE0AC06PublicE0Vvg [weak]
               = CryptoKit.MLDSA65.PrivateKey.publicKey.getter : CryptoKit.MLDSA65.PublicKey
CryptoKit    _$s9CryptoKit7MLDSA65O10PrivateKeyV9signature3for10Foundation4DataVx_tKAH0I8ProtocolRzlF [weak]
               = CryptoKit.MLDSA65.PrivateKey.signature<A where A: Foundation.DataProtocol>(for: A) throws -> Foundation.Data
CryptoKit    _$s9CryptoKit7MLDSA65O10PrivateKeyVAEyKcfC [weak]
               = CryptoKit.MLDSA65.PrivateKey.init() throws -> CryptoKit.MLDSA65.PrivateKey
CryptoKit    _$s9CryptoKit7MLDSA65O10PrivateKeyVMa [weak]
               = type metadata accessor for CryptoKit.MLDSA65.PrivateKey
CryptoKit    _$s9CryptoKit7MLDSA65O9PublicKeyV16isValidSignature_3forSbx_q_t10Foundation12DataProtocolRzAhIR_r0_lF [weak]
               = CryptoKit.MLDSA65.PublicKey.isValidSignature<A, B where A: Foundation.DataProtocol, B: Foundation.DataProtocol>(_: A, for: B) -> Swift.Bool
CryptoKit    _$s9CryptoKit7MLDSA65O9PublicKeyVMa [weak]
               = type metadata accessor for CryptoKit.MLDSA65.PublicKey
CryptoKit    _$s9CryptoKit8InsecureO3MD5VAA12HashFunctionAAMc
               = protocol conformance descriptor for CryptoKit.Insecure.MD5 : CryptoKit.HashFunction in CryptoKit
CryptoKit    _$s9CryptoKit8InsecureO3MD5VMa
               = type metadata accessor for CryptoKit.Insecure.MD5
CryptoKit    _$s9CryptoKit8InsecureO9MD5DigestVMa
               = type metadata accessor for CryptoKit.Insecure.MD5Digest
CryptoKit    _$s9CryptoKit8InsecureO9MD5DigestVSTAAMc
               = protocol conformance descriptor for CryptoKit.Insecure.MD5Digest : Swift.Sequence in CryptoKit
CryptoKit    _$s9CryptoKit8MLKEM768O10PrivateKeyV06publicE0AC06PublicE0Vvg [weak]
               = CryptoKit.MLKEM768.PrivateKey.publicKey.getter : CryptoKit.MLKEM768.PublicKey
CryptoKit    _$s9CryptoKit8MLKEM768O10PrivateKeyV11decapsulateyAA09SymmetricE0VxK10Foundation12DataProtocolRzlF [weak]
               = CryptoKit.MLKEM768.PrivateKey.decapsulate<A where A: Foundation.DataProtocol>(A) throws -> CryptoKit.SymmetricKey
CryptoKit    _$s9CryptoKit8MLKEM768O10PrivateKeyVAEyKcfC [weak]
               = CryptoKit.MLKEM768.PrivateKey.init() throws -> CryptoKit.MLKEM768.PrivateKey
CryptoKit    _$s9CryptoKit8MLKEM768O10PrivateKeyVMa [weak]
               = type metadata accessor for CryptoKit.MLKEM768.PrivateKey
CryptoKit    _$s9CryptoKit8MLKEM768O9PublicKeyV11encapsulateAA3KEMO19EncapsulationResultVyKF [weak]
               = CryptoKit.MLKEM768.PublicKey.encapsulate() throws -> CryptoKit.KEM.EncapsulationResult
CryptoKit    _$s9CryptoKit8MLKEM768O9PublicKeyVMa [weak]
               = type metadata accessor for CryptoKit.MLKEM768.PublicKey
ProbeKit     _$s8ProbeKitAAO10hmacSha384SSyFZ
               = static ProbeKit.ProbeKit.hmacSha384() -> Swift.String
ProbeKit     _$s8ProbeKitAAO6aesEcbSSyFZ
               = static ProbeKit.ProbeKit.aesEcb() -> Swift.String
ProbeKit     _$s8ProbeKitAAO6sha384SSyFZ
               = static ProbeKit.ProbeKit.sha384() -> Swift.String
Security     _SecKeyCreateRandomKey
Security     _kSecAttrKeySizeInBits
Security     _kSecAttrKeyType
Security     _kSecAttrKeyTypeECSECPrimeRandom
Security     _kSecAttrKeyTypeRSA
libSystem    _CCCrypt
libSystem    _CCCryptorCreate
libSystem    _CCCryptorFinal
libSystem    _CCCryptorRelease
libSystem    _CCCryptorUpdate
libSystem    _CCHmac
libSystem    _CCKeyDerivationPBKDF
libSystem    _CC_MD5
libSystem    _CC_SHA1
libSystem    _CC_SHA512
```

### ProbeKit: 13 (A), 12 (B), 12 (C) crypto imports

```
CryptoKit    _$s9CryptoKit12SymmetricKeyV4sizeAcA0cD4SizeV_tcfC
               = CryptoKit.SymmetricKey.init(size: CryptoKit.SymmetricKeySize) -> CryptoKit.SymmetricKey
CryptoKit    _$s9CryptoKit12SymmetricKeyVMa
               = type metadata accessor for CryptoKit.SymmetricKey
CryptoKit    _$s9CryptoKit16SymmetricKeySizeV7bits256ACvgZ
               = static CryptoKit.SymmetricKeySize.bits256.getter : CryptoKit.SymmetricKeySize
CryptoKit    _$s9CryptoKit16SymmetricKeySizeVMa
               = type metadata accessor for CryptoKit.SymmetricKeySize
CryptoKit    _$s9CryptoKit24HashedAuthenticationCodeVMa  (only A)
               = type metadata accessor for CryptoKit.HashedAuthenticationCode
CryptoKit    _$s9CryptoKit24HashedAuthenticationCodeVMn
               = nominal type descriptor for CryptoKit.HashedAuthenticationCode
CryptoKit    _$s9CryptoKit24HashedAuthenticationCodeVyxGSTAAMc
               = protocol conformance descriptor for CryptoKit.HashedAuthenticationCode<A> : Swift.Sequence in CryptoKit
CryptoKit    _$s9CryptoKit4HMACV18authenticationCode3for5usingAA020HashedAuthenticationE0VyxGqd___AA12SymmetricKeyVt10Foundation12DataProtocolRd__lFZ
               = static CryptoKit.HMAC.authenticationCode<A where A1: Foundation.DataProtocol>(for: A1, using: CryptoKit.SymmetricKey) -> CryptoKit.HashedAuthenticationCode<A>
CryptoKit    _$s9CryptoKit6SHA384VAA12HashFunctionAAMc
               = protocol conformance descriptor for CryptoKit.SHA384 : CryptoKit.HashFunction in CryptoKit
CryptoKit    _$s9CryptoKit6SHA384VMa
               = type metadata accessor for CryptoKit.SHA384
CryptoKit    _$s9CryptoKit6SHA384VMn
               = nominal type descriptor for CryptoKit.SHA384
libSystem    _CCCrypt
libSystem    _CC_SHA384
```

//// rules-crypto-js.js
const C = require("crypto-js");
// Keys as text.
exports.plain = function (d, k) { return C.AES.encrypt(d, k); };
exports.passphrase = function (d) { return C.AES.encrypt(d, "correct horse"); };
exports.passphraseKdf = function (d, f) { return C.AES.encrypt(d, "correct horse", { kdf: f }); };
exports.passphraseHasher = function (d) { return C.AES.decrypt(d, "correct horse", { hasher: C.algo.SHA256 }); };
exports.passphraseIv = function (d) { return C.AES.encrypt(d, "correct horse", { iv: C.enc.Hex.parse("000102030405060708090a0b0c0d0e0f") }); };
exports.passphraseOptions = function (d, o) { return C.AES.encrypt(d, "correct horse", o); };
exports.maybeText = function (d, k, b) { return C.AES.encrypt(d, b ? "correct horse" : k); };
exports.des = function (d) { return C.TripleDES.encrypt(d, "correct horse"); };
exports.rc4 = function (d) { return C.RC4.encrypt(d, "correct horse"); };
exports.rabbit = function (d, k) { return C.Rabbit.decrypt(d, k); };
// Keys as words, modes, paddings and IVs.
exports.fixedKey = function (d, iv) { return C.AES.encrypt(d, C.enc.Utf8.parse("0123456789abcdef"), { iv: iv }); };
exports.fixedHex = function (d) {
  return C.AES.decrypt(d, C.enc.Hex.parse("8f3a17c2d95b04e6714ca8f0295d3be8612f9c07da43b15e80f6247bc91ed35a"), { mode: C.mode.ECB, padding: C.pad.NoPadding });
};
exports.fixedIv = function (d) {
  const key = C.enc.Base64.parse("AAECAwQFBgcICQoLDA0ODw=="), iv = C.enc.Hex.parse("000102030405060708090a0b0c0d0e0f");
  return C.AES.encrypt(d, key, { iv: iv, mode: C.mode.CTR, padding: C.pad.NoPadding });
};
exports.fixedIvEcb = function (d) {
  const key = C.enc.Utf8.parse("0123456789abcdef");
  return C.AES.encrypt(d, key, { iv: key, mode: C.mode.ECB });
};
exports.fixedIvAnyKey = function (d, k) { return C.AES.encrypt(d, k, { iv: C.enc.Utf8.parse("0123456789abcdef") }); };
exports.hashedKey = function (d, k) { return C.AES.encrypt(d, C.SHA256(k), { iv: C.enc.Utf8.parse("0123456789abcdef") }); };
exports.wrongSize = function (d, iv) { return C.AES.encrypt(d, C.enc.Utf8.parse("0123456789"), { iv: iv }); };
exports.twoKeys = function (d, iv) { return C.TripleDES.encrypt(d, C.enc.Utf8.parse("0123456789abcdef01234567"), { iv: iv, mode: C.mode.CFB }); };
exports.changedKey = function (d, iv) {
  const key = C.enc.Utf8.parse("0123456789abcdef");
  key.sigBytes = 24;
  return C.AES.encrypt(d, key, { iv: iv });
};
exports.concatKey = function (d, iv, more) {
  const key = C.enc.Utf8.parse("0123456789abcdef");
  key.concat(more);
  return C.AES.encrypt(d, key, { iv: iv });
};
exports.givenKey = function (d, iv, f) {
  const key = C.enc.Utf8.parse("0123456789abcdef");
  f(key);
  return C.AES.encrypt(d, key, { iv: iv });
};
// Options that are not all known.
exports.mode = function (d, k, m) { return C.AES.encrypt(d, k, { mode: m }); };
exports.eitherMode = function (d, k, b) { return C.AES.encrypt(d, k, { mode: b ? C.mode.ECB : C.mode.CBC }); };
exports.undefinedMode = function (d, k) { return C.AES.encrypt(d, k, { mode: undefined }); };
exports.spread = function (d, k, o) { return C.AES.encrypt(d, k, { padding: C.pad.NoPadding, ...o }); };
exports.laterMode = function (d, k) {
  const o = {};
  o.mode = C.mode.ECB;
  return C.AES.encrypt(d, k, o);
};
exports.changedOptions = function (d, k, f) {
  const o = { mode: C.mode.ECB };
  f(o);
  return C.AES.encrypt(d, k, o);
};
// Keys derived, hashes and MACs.
exports.derive = function (p, s) { return C.PBKDF2(p, s, { keySize: 8, iterations: 1000 }); };
exports.deriveHash = function (p, s) { return C.PBKDF2(p, s, { keySize: 8, iterations: 600000, hasher: C.algo.SHA512 }); };
exports.deriveDefault = function (p, s) { return C.PBKDF2(p, s); };
exports.deriveFixed = function (s) { return C.PBKDF2("correct horse", s, { iterations: 1000, hasher: C.algo.SHA1 }); };
exports.md5 = function (d) { return C.MD5(d); };
exports.sha3 = function (d) { return C.SHA3(d); };
exports.mac = function (d, k) { return C.HmacSHA256(d, k); };
exports.fixedMac = function (d) { return C.HmacSHA1(d, "correct horse"); };
//// rules-node-forge.js
const forge = require("node-forge");
exports.gcm = function (k) { return forge.cipher.createCipher("AES-GCM", k); };
exports.lower = function (k) { return forge.cipher.createDecipher("3des-cfb", k); };
exports.fixed = function () { return forge.cipher.createCipher("AES-CBC", "0123456789abcdef"); };
exports.desShort = function () { return forge.cipher.createCipher("DES-CBC", "01234567"); };
exports.desLong = function () { return forge.cipher.createCipher("DES-CBC", "abcdefgh01234567ABCDEFGH"); };
exports.desMiddle = function () { return forge.cipher.createCipher("DES-CBC", "abcdefgh01234567"); };
exports.desAny = function (k) { return forge.cipher.createCipher("DES-CBC", k); };
exports.tripleLong = function () { return forge.cipher.createCipher("3DES-ECB", "abcdefgh01234567ABCDEFGH"); };
exports.tripleShort = function () { return forge.cipher.createCipher("3DES-ECB", "abcdefgh01234567"); };
exports.digest = function () { return forge.md.sha256.create(); };
exports.noCipher = function (k) { return forge.cipher.createCipher("DES-GCM", k); };
exports.anyCipher = function (a, k) { return forge.cipher.createCipher(a, k); };
exports.pair = function () { return forge.pki.rsa.generateKeyPair(1024); };
exports.pairOptions = function (f) { return forge.pki.rsa.generateKeyPair({ bits: 3072, workers: 2 }, f); };
exports.pairDefault = function () { return forge.pki.rsa.generateKeyPair(); };
exports.pairNoBits = function (f) { return forge.pki.rsa.generateKeyPair({ workers: 2 }, f); };
exports.pairAny = function (n) { return forge.pki.rsa.generateKeyPair(n); };
exports.derive = function (p, s) { return forge.pkcs5.pbkdf2(p, s, 1000, 32); };
exports.deriveText = function (p, s) { return forge.pkcs5.pbkdf2(p, s, 600000, 32, "sha256"); };
exports.deriveHash = function (s, n) { return forge.pkcs5.pbkdf2("correct horse", s, n, 32, forge.md.sha512.create()); };
//// rules-jsencrypt.js
const JSEncrypt = require("jsencrypt").JSEncrypt;
exports.lock = function (d, k) {
  const j = new JSEncrypt();
  j.setPublicKey(k);
  return j.encrypt(d);
};
exports.oaep = function (d, k) {
  const j = new JSEncrypt();
  j.setPublicKey(k);
  return j.encryptOAEP(d);
};
exports.pair = function () { return new JSEncrypt().getPrivateKey(); };
exports.pairSize = function () { return new JSEncrypt({ default_key_size: 2048 }).getPublicKey(); };
exports.pairText = function () { return new JSEncrypt({ default_key_size: "4096" }).getKey(); };
exports.pairAny = function (o) { return new JSEncrypt(o).getPublicKey(); };
exports.pairKey = function (k) { return new JSEncrypt({ key: k }).getPublicKey(); };
exports.pairSet = function (k) {
  const j = new JSEncrypt();
  if (k) j.setPrivateKey(k);
  return j.getPublicKey();
};
exports.pairGiven = function (f) {
  const j = new JSEncrypt();
  f({ made: j });
  return j.getPublicKey();
};
exports.pairWritten = function (k) {
  const j = new JSEncrypt();
  j.default_key_size = k;
  return j.getPublicKey();
};
//// rules-import.js
// `import CryptoJS, { DES } from "crypto-js"` as Babel 7.26.10 writes it, with its helper.
Object.defineProperty(exports, "__esModule", { value: true });
var _cryptoJs = _interopRequireWildcard(require("crypto-js"));
var cache;
function _interopRequireWildcard(e, t) { if (!t && e && e.__esModule) return e; var r, c, a = Object.defineProperty, n = { __proto__: null, default: e }; if (Object(e) !== e) return n; if (cache || "function" != typeof WeakMap || (cache = new WeakMap()), cache) { if (cache.has(e)) return cache.get(e); cache.set(e, n); } for (c in e) "default" !== c && {}.hasOwnProperty.call(e, c) && ((r = a && Object.getOwnPropertyDescriptor(e, c)) && (r.get || r.set) ? a(n, c, r) : n[c] = e[c]); return n; }
exports.whole = function (d, k) { return _cryptoJs.default.AES.encrypt(d, k); };
exports.named = function (d, k) { return _cryptoJs.TripleDES.encrypt(d, k); };
//// rules-imports.js
// Two of them: the helper stays a function.
Object.defineProperty(exports, "__esModule", { value: true });
var C = _interopRequireWildcard(require("crypto-js"));
var F = _interopRequireWildcard(require("node-forge"));
var cache;
function _interopRequireWildcard(e, t) { if (!t && e && e.__esModule) return e; var r, c, a = Object.defineProperty, n = { __proto__: null, default: e }; if (Object(e) !== e) return n; if (cache || "function" != typeof WeakMap || (cache = new WeakMap()), cache) { if (cache.has(e)) return cache.get(e); cache.set(e, n); } for (c in e) "default" !== c && {}.hasOwnProperty.call(e, c) && ((r = a && Object.getOwnPropertyDescriptor(e, c)) && (r.get || r.set) ? a(n, c, r) : n[c] = e[c]); return n; }
exports.whole = function (d, k) { return C.AES.decrypt(d, k); };
exports.forge = function (k) { return F.cipher.createCipher("AES-GCM", k); };
//// rules-bare.js
// Functions by a name of their own.
const { SHA256, HmacSHA1, SHA3, PBKDF2 } = require("crypto-js");
exports.hash = function (d) { return SHA256(d); };
exports.inline = function (d) { return require("crypto-js").SHA256(d); };
exports.mac = function (d, k) { return HmacSHA1(d, k); };
exports.fixedMac = function (d) { return HmacSHA1(d, "correct horse"); };
exports.sha3 = function (d) { return SHA3(d); };
exports.derive = function (p, s) { return PBKDF2(p, s, { iterations: 1000 }); };

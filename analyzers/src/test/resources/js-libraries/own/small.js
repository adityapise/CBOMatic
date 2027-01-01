//// crypto-js
// CBOMatic test input (Apache-2.0). Small libraries with the names of the real ones, for app/rules.js.
var C = { enc: {}, mode: {}, pad: {}, algo: {}, lib: {} };
["Utf8", "Hex", "Base64"].forEach(function (n) { C.enc[n] = { parse: function (t) { return { text: t, form: n }; } }; });
["CBC", "ECB", "CTR", "CFB"].forEach(function (n) { C.mode[n] = { mode: n }; });
["Pkcs7", "NoPadding"].forEach(function (n) { C.pad[n] = { pad: n }; });
["AES", "TripleDES", "RC4", "Rabbit"].forEach(function (n) {
  C[n] = { encrypt: function (d, k, o) { return [n, d, k, o]; }, decrypt: function (d, k, o) { return [o, k, d, n]; } };
});
["MD5", "SHA1", "SHA256", "SHA512", "SHA3"].forEach(function (n) {
  C.algo[n] = { hash: n };
  C[n] = function (d) { return [n, d]; };
  C["Hmac" + n] = function (d, k) { return [n, d, k]; };
});
C.PBKDF2 = function (p, s, o) { return [p, s, o]; };
module.exports = C;
//// node-forge
var F = { cipher: {}, pki: { rsa: {} }, pkcs5: {}, md: {} };
F.cipher.createCipher = function (a, k) { return [a, k, 1]; };
F.cipher.createDecipher = function (a, k) { return [a, k, 2]; };
F.pki.rsa.generateKeyPair = function (b, e, o, f) { return [b, e, o, f]; };
F.pkcs5.pbkdf2 = function (p, s, c, n, m, f) { return [p, s, c, n, m, f]; };
["sha256", "sha512"].forEach(function (n) { F.md[n] = { create: function () { return { md: n }; } }; });
module.exports = F;
//// jsencrypt
function JSEncrypt(o) { this.o = o; }
["encrypt", "encryptOAEP", "setPublicKey", "setPrivateKey", "getKey", "getPublicKey", "getPrivateKey"].forEach(function (n) {
  JSEncrypt.prototype[n] = function (v) { return [n, v, this.o]; };
});
exports.JSEncrypt = JSEncrypt;

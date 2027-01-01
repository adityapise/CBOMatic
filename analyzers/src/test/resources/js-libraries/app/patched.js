//// patch.js
var CryptoJS = require("crypto-js"), forge = require("node-forge");
CryptoJS.AES = { encrypt: function (m) { return m; } };
CryptoJS.RC4.encrypt = function (m) { return m; };
require("crypto-js/tripledes").encrypt = function (m) { return m; };
CryptoJS.lib.WordArray.random = function (n) { return global.randomWords(n); };
forge.cipher.createCipher = function (a, k) { return k; };
forge.random.getBytes = function (n) { return global.randomBytes(n); };
//// calls.js
require("app/patch");
var CryptoJS = require("crypto-js"), forge = require("node-forge");
exports.a = function (d, k) { return CryptoJS.AES.encrypt(d, k, "N21|AES replaced"); };
exports.b = function (d, k) { return CryptoJS.RC4.encrypt(d, k, "N22|encrypt replaced"); };
exports.c = function (d, k) { return CryptoJS.TripleDES.encrypt(d, k, "N23|encrypt replaced through another module"); };
exports.d = function (k) { return forge.cipher.createCipher("AES-CBC", k, "N24|createCipher replaced"); };
exports.e = function (d, k) { return CryptoJS.Rabbit.encrypt(d, k, "T61|crypto-js|Rabbit.encrypt"); };
exports.f = function (k) { return forge.cipher.createDecipher("AES-CBC", k, "T62|node-forge|cipher.createDecipher"); };

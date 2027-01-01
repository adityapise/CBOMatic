//// stub.js
module.exports = { name: "CryptoJS", kdf: "EvpKDF", algo: "WordArray", base: "BufferedBlockAlgorithm", AES: { encrypt: function (m, k) { return m; } } };
//// wrapper.js
var CryptoJS = require("crypto-js");
exports.AES = { encrypt: function (m, k) { return CryptoJS.AES.encrypt(m, k, "T51|crypto-js|AES.encrypt"); } };
exports.CryptoJS = { AES: exports.AES };
//// own-core.js
module.exports = { AES: { encrypt: function (m) { return m; } }, lib: { WordArray: {} }, algo: {} };
//// own-umd.js
(function (root, factory) {
  if (typeof exports === "object") {
    module.exports = exports = factory(require("app/own-core"));
  } else if (typeof define === "function" && define.amd) {
    define(["./core"], factory);
  } else {
    root.CryptoJS = factory(root.CryptoJS);
  }
}(this, function (CryptoJS) { return CryptoJS; }));
//// mixed-umd.js
(function (root, factory) {
  if (typeof exports === "object") {
    module.exports = exports = factory(require("app/own-core"), require("crypto-js/core"));
  } else if (typeof define === "function" && define.amd) {
    define(["./core"], factory);
  } else {
    root.CryptoJS = factory(root.CryptoJS);
  }
}(this, function (CryptoJS) { return CryptoJS; }));
//// forked-index.js
FORK OF crypto-js/index.js
//// own-forge.js
module.exports = { options: { usePureJavaScript: false } };
//// own-forge-cipher.js
var forge = require("app/own-forge");
module.exports = forge.cipher = forge.cipher || {};
forge.cipher.createCipher = function (a, k) { return k; };
//// calls.js
var _stub = require("app/stub"), _wrapper = require("app/wrapper"), _umd = require("app/own-umd"), _mixed = require("app/mixed-umd");
var _forge = require("app/own-forge");
require("app/own-forge-cipher");
var _fork = require("app/forked-index");
exports.a = function (d, k) { return _stub.AES.encrypt(d, k, "N01|own object"); };
exports.b = function (d, k) { return _wrapper.AES.encrypt(d, k, "N02|own wrapper"); };
exports.c = function (d, k) { return _wrapper.CryptoJS.AES.encrypt(d, k, "N03|own wrapper with the name CryptoJS"); };
exports.d = function (d, k) { return _umd.AES.encrypt(d, k, "N04|the UMD wrapper of crypto-js around an own object"); };
exports.e = function (d, k) { return _mixed.AES.encrypt(d, k, "N05|the UMD wrapper around an own object and the real core"); };
exports.f = function (d, k) { return _forge.cipher.createCipher("AES-CBC", k, "N06|own object with the strings of forge.js"); };
exports.g = function (d, k) { return _fork.AES.encrypt(d, k, "N13|index.js of crypto-js with an own core"); };
//// choices.js
var C = global.useOwn ? require("app/stub") : require("crypto-js");
exports.a = function (d, k) { return C.AES.encrypt(d, k, "N07|own object or crypto-js"); };
var D = require("crypto-js");
exports.set = function (x) { D = x; };
exports.b = function (d, k) { return D.AES.encrypt(d, k, "N08|variable that is written again"); };
var E = Object.assign({}, require("crypto-js"), { AES: { encrypt: function (m) { return m; } } });
exports.c = function (d, k) { return E.AES.encrypt(d, k, "N09|copy with its own AES"); };
var F = Object.create(require("crypto-js"));
F.AES = { encrypt: function (m) { return m; } };
exports.d = function (d, k) { return F.AES.encrypt(d, k, "N10|heir with its own AES"); };
exports.e = function (C, k) { return C.AES.encrypt("x", k, "N11|parameter"); };
var forge = Object.assign({}, require("node-forge"));
forge.cipher = { createCipher: function (a, k) { return k; } };
exports.f = function (k) { return forge.cipher.createCipher("AES-CBC", k, "N12|copy with its own cipher"); };
//// async-choices.js
exports.run = function* (net, own) {
  var C = yield net.first();
  if (own) C = require("app/stub");
  yield C.AES.encrypt("x", own, "N14|variable of a generator with two values");
  for (const D of [require("app/stub"), require("crypto-js")]) {
    const k = yield net.key();
    yield () => D.AES.encrypt(k, k, "N15|variable of a loop in a generator");
  }
};

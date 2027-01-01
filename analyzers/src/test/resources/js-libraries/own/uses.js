// CBOMatic test input (Apache-2.0). Apps that use the small library of library.js, each put after it by prove.py, in ways that
// cannot be followed; the expected notes are in HbcCallRulesTest.
//// stored-this
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  function Safe() { this.c = C; }
  Safe.prototype.seal = function (d, k) { return this.c.AES.encrypt(d, k); };
  exports.Safe = Safe;
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// variable-object
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  var box = { c: C.AES };
  exports.seal = function (d, k) { return box.c.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// written-twice
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  var a = C.AES;
  exports.set = function (b) { a = b; };
  exports.seal = function (d, k) { return a.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// either
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.seal = function (d, k, b) { return (b ? C.AES : C.DES).encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// exported
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  Object.defineProperty(exports, "des", { enumerable: true, get: function () { return C.DES; } });
  exports.aes = C.AES;
}, 5, [3]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var E = require(dependencyMap[0]);
  exports.seal = function (d, k) { return E.aes.encrypt(d, k); };
  exports.other = function (d, k) { return E.des.encrypt(d, k); };
}, 6, [5]);
//// exported-object
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  module.exports = { aes: C.AES };
}, 5, [3]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var E = require(dependencyMap[0]);
  exports.seal = function (d, k) { return E.aes.encrypt(d, k); };
}, 6, [5]);
//// no-rule
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var J = require(dependencyMap[1]).JSEncrypt, C = require(dependencyMap[0]);
  exports.seal = function (d) { return C.AES.createEncryptor(d); };
  exports.words = function (d) { return C.enc.Utf8.parse(d); };
  exports.open = function (d, k) { var j = new J(); j.setPrivateKey(k); return j.decrypt(d); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3, 4]);
//// exported-spread
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  module.exports = { aes: C.AES, ...global.more };
  global.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var E = require(dependencyMap[0]);
  exports.seal = function (d, k) { return E.aes.encrypt(d, k); };
}, 6, [5]);
//// exported-getter
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.box = { aes: C.AES, get more() { return global.more; } };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var E = require(dependencyMap[0]);
  exports.seal = function (d, k) { return E.box.aes.encrypt(d, k); };
}, 6, [5]);
//// by-name
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.seal = function (d, k, n) { return C[n].encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// object-by-name
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.seal = function (d, k, n) { return ({ aes: C.AES, des: C.AES })[n].encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);

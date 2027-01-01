// CBOMatic test input (Apache-2.0). Apps that change the small library of library.js: prove.py puts the library before each
// part. `probe` is the call whose method may not be the library's any more, `other` one that still is.
//// prototype
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var J = require(dependencyMap[1]).JSEncrypt, C = require(dependencyMap[0]);
  J.prototype.encrypt = function (d) { return d; };
  exports.probe = function (d) { var j = new J(2048); return j.encrypt(d); };
  exports.other = function (d, k) { return C.AES.encrypt(d, k); };
}, 5, [3, 4]);
//// instance
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var J = require(dependencyMap[1]).JSEncrypt, C = require(dependencyMap[0]);
  exports.probe = function (d) { var j = new J(2048); j.encrypt = global.own; return j.encrypt(d); };
  exports.other = function (d, k) { return C.AES.encrypt(d, k); };
}, 5, [3, 4]);
//// instance-assign
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var J = require(dependencyMap[1]).JSEncrypt, C = require(dependencyMap[0]);
  exports.probe = function (d) { var j = new J(2048); Object.assign(j, global.own); return j.encrypt(d); };
  exports.other = function (d, k) { return C.AES.encrypt(d, k); };
}, 5, [3, 4]);
//// parameter
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  function own(o) { o.encrypt = function (d) { return d; }; }
  own(C.AES);
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.AES.decrypt(d, k); };
}, 5, [3]);
//// assign
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  Object.assign(C, { AES: { encrypt: function (d) { return d; } } });
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
}, 5, [3]);
//// define-property
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  Object.defineProperty(C.AES, global.name, { value: function (d) { return d; } });
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// define-properties
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  Object.defineProperties(C.AES, { encrypt: { value: function (d) { return d; } } });
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// set-prototype
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  Object.setPrototypeOf(C.AES, { encrypt: function (d) { return d; } });
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// reflect-set
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  Reflect.set(C.AES, "encrypt", function (d) { return d; });
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// reflect-define
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  Reflect.defineProperty(C.AES, "encrypt", { value: function (d) { return d; } });
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// handed-on
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  require(dependencyMap[1])(global.own, C.AES);
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3, 6]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (from, to) { for (var k in from) to[k] = from[k]; };
}, 6, []);
//// own-class
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  function Store(k) { this.k = k; }
  Store.prototype.encrypt = function (d) { return C.AES.encrypt(d, this.k); };
  exports.Store = Store;
  exports.other = function (d, k) { return C.AES.encrypt(d, k); };
}, 5, [3]);
//// unknown-build
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = { CryptoJS: 1, WordArray: 2, BufferedBlockAlgorithm: 3 };
  C.AES = { encrypt: function (d) { return d; } };
  module.exports = C;
}, 5, []);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
}, 6, [5]);
//// own-import
// The import helper of Babel but for one place.
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  Object.defineProperty(exports, "__esModule", { value: true });
  var C = _interopRequireWildcard(require(dependencyMap[0]));
  var cache;
  function _interopRequireWildcard(e, t) { if (!t && e && e.__esModule) return e; var r, c, a = Object.defineProperty, n = { __proto__: null, default: e }; if (Object(e) !== e) return n; if (cache || "function" != typeof WeakMap || (cache = new WeakMap()), cache) { if (cache.has(e)) return cache.get(e); cache.set(e, n); } for (c in e) "default" !== c && {}.hasOwnProperty.call(e, c) && ((r = a && Object.getOwnPropertyDescriptor(e, c)) && (r.get || r.set) ? a(n, c, r) : n[c] = cache[c]); return n; }
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
}, 5, [3]);
//// in-object
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  require(dependencyMap[1])({ aes: C.AES });
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3, 6]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (o) { o.aes.encrypt = function (d) { return d; }; };
}, 6, []);
//// in-array
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  [C.AES].forEach(global.own);
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// either
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  require(dependencyMap[1])(global.own, global.flag ? C.AES : C.DES);
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
}, 5, [3, 6]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (from, to) { to.encrypt = from; };
}, 6, []);
//// returned
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.get = function () { return C.AES; };
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  require(dependencyMap[0]).get().encrypt = function (d) { return d; };
}, 6, [5]);
//// returned-object
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.get = function () { return { aes: C.AES }; };
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  require(dependencyMap[0]).get().aes.encrypt = function (d) { return d; };
}, 6, [5]);
//// stored
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.box = { inside: { aes: C.AES } };
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  require(dependencyMap[0]).box.inside.aes.encrypt = function (d) { return d; };
}, 6, [5]);
//// by-name
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  C.AES[global.name](global.own);
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// rsa-given
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var J = require(dependencyMap[1]).JSEncrypt, C = require(dependencyMap[0]);
  exports.probe = function (d) { var j = new J(2048); require(dependencyMap[2])(j); return j.encrypt(d); };
  exports.other = function (d, k) { return C.AES.encrypt(d, k); };
}, 5, [3, 4, 6]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (o) { o.encrypt = function (d) { return d; }; };
}, 6, []);
//// rsa-in-object
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var J = require(dependencyMap[1]).JSEncrypt, C = require(dependencyMap[0]);
  exports.probe = function (d) { var j = new J(2048); require(dependencyMap[2])({ aes: j }); return j.encrypt(d); };
  exports.other = function (d, k) { return C.AES.encrypt(d, k); };
}, 5, [3, 4, 6]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (o) { o.aes.encrypt = function (d) { return d; }; };
}, 6, []);
//// module-given
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.aes = C.AES;
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  require(dependencyMap[1])(require(dependencyMap[0]));
}, 6, [5, 7]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (o) { o.aes.encrypt = function (d) { return d; }; };
}, 7, []);
//// before-spread
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  require(dependencyMap[1])({ aes: C.AES, ...global.more });
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3, 6]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (o) { o.aes.encrypt = function (d) { return d; }; };
}, 6, []);
//// before-getter
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  require(dependencyMap[1])({ aes: C.AES, get more() { return global.more; } });
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3, 6]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (o) { o.aes.encrypt = function (d) { return d; }; };
}, 6, []);
//// read-by-name
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  C[global.name].encrypt = function (d) { return d; };
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3]);
//// written-by-name
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  var o = {};
  o[global.name] = C.AES;
  require(dependencyMap[1])(o);
  exports.probe = function (d, k) { return C.AES.encrypt(d, k); };
  exports.other = function (d, k) { return C.DES.encrypt(d, k); };
}, 5, [3, 6]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (o) { for (var n in o) o[n].encrypt = function (d) { return d; }; };
}, 6, []);

// CBOMatic test input (Apache-2.0). A small library in the form of crypto-js, and an app that uses it.
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = { enc: {}, make: function (f) { return { encrypt: f, decrypt: f }; } };
  module.exports = C;
}, 0, []);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  (function (root, factory) {
    module.exports = exports = factory(require(dependencyMap[0]));
  })(this, function (C) { C.AES = C.make(function (d, k) { return d + k + 'aes'; }); return C.AES; });
}, 1, [0]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  (function (root, factory) {
    module.exports = exports = factory(require(dependencyMap[0]));
  })(this, function (C) { C.DES = C.make(function (d, k) { return d + k + 'des'; }); return C.DES; });
}, 2, [0]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  (function (root, factory) {
    module.exports = exports = factory(require(dependencyMap[0]), require(dependencyMap[1]), require(dependencyMap[2]));
  })(this, function (C) { return C; });
}, 3, [0, 1, 2]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  function JSEncrypt(o) { this.size = o; }
  JSEncrypt.prototype.encrypt = function (d) { return d + this.size; };
  exports.JSEncrypt = JSEncrypt;
}, 4, []);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]), J = require(dependencyMap[1]).JSEncrypt;
  exports.aes = function (d, k) { return C.AES.encrypt(d, k); };
  exports.des = function (d, k) { return C.DES.encrypt(d, k); };
  exports.one = function (d, k) { return require(dependencyMap[2]).decrypt(d, k); };
  exports.rsa = function (d) { var j = new J(2048); return j.encrypt(d); };
  exports.given = function (f) { f(new J(1024)); };
}, 5, [3, 4, 1]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[1])(require(dependencyMap[0]));
  exports.all = function (d, k) { return C.AES.encrypt(d, k); };
}, 6, [3, 7]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = function (m) { var n = {}; for (var k in m) n[k] = m[k]; return n; };
}, 7, []);

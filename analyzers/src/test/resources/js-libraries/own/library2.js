// CBOMatic test input (Apache-2.0). The library of library.js; another module writes to it.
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
  require(dependencyMap[1]).encrypt = function (d) { return d; };
}, 5, [3, 2]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var C = require(dependencyMap[0]);
  exports.aes = function (d, k) { return C.AES.encrypt(d, k); };
  exports.des = function (d, k) { return C.DES.encrypt(d, k); };
}, 6, [3]);

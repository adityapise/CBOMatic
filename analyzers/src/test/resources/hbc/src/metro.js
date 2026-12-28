// CBOMatic test input (Apache-2.0). Modules in the shape the Metro bundler writes them.
// Module 1 only returns its input: a lookalike, the negative case (interop.js has the positive stub).
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var CryptoJS = require(dependencyMap[0]);
  var config = importDefault(dependencyMap[1]);
  exports.seal = function (data) {
    return CryptoJS.AES.encrypt(data, config.key, { mode: CryptoJS.mode.ECB });
  };
}, 0, [1, 2]);

__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = { AES: { encrypt: function (d) { return d; } }, mode: { ECB: 1 } };
}, 1, []);

__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  exports.default = { key: 'test-key-not-a-secret' };
}, 2, []);

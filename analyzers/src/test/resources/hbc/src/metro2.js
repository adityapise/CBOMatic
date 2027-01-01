// CBOMatic test input (Apache-2.0). Metro modules as Babel writes them: a shared helper, a lazy require, re-exports.
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var _interopRequireDefault = require(dependencyMap[0]);
  Object.defineProperty(exports, '__esModule', { value: true });
  exports.seal = exports.late = void 0;
  var _aes = _interopRequireDefault(require(dependencyMap[1]));
  var _plain = _interopRequireDefault(require(dependencyMap[2]));
  exports.seal = function seal(d, k) { return _aes.default.encrypt(d, k); };
  exports.late = function late(d) { return require(dependencyMap[3]).cipher.start(d); };
  exports.plain = function plain(d) { return _plain.default.forge.start(d); };
  exports.other = function other(d) { return require(dependencyMap[3]).viaGetter(d); };
}, 0, [1, 2, 4, 3]);

__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  function _interopRequireDefault(e) { return e && e.__esModule ? e : { default: e }; }
  module.exports = _interopRequireDefault, module.exports.__esModule = true, module.exports.default = module.exports;
}, 1, []);

__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  Object.defineProperty(exports, '__esModule', { value: true });
  exports.default = { encrypt: function (d, k) { return d; } };
}, 2, []);

__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  Object.defineProperty(exports, '__esModule', { value: true });
  var _lib = require(dependencyMap[0]);
  exports.cipher = _lib.forge;
  Object.defineProperty(exports, 'viaGetter', { enumerable: true, get: function () { return _lib.make; } });
}, 3, [4]);

__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = { forge: { start: function (d) { return d; } }, make: function (d) { return d; } };
}, 4, []);

__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  exports.fixed = function fixed(d) { return require(4).forge.start(d); };
}, 5, []);

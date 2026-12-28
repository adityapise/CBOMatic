// CBOMatic test input (Apache-2.0). Imports the way Babel writes them inside Metro modules, and a crypto-js stub.
function _interopRequireDefault(obj) {
  return obj && obj.__esModule ? obj : { default: obj };
}
function _interopRequireWildcard(obj) {
  if (obj && obj.__esModule) return obj;
  var copy = { default: obj };
  for (var k in obj) copy[k] = obj[k];
  return copy;
}

__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var _cryptoJs = _interopRequireDefault(require(dependencyMap[0]));
  var star = _interopRequireWildcard(require(dependencyMap[0]));
  var all = importAll(dependencyMap[0]);
  exports.viaDefault = function (d, k) { return _cryptoJs.default.AES.encrypt(d, k); };
  exports.viaWildcard = function (d, k) { return star.default.AES.encrypt(d, k); };
  exports.viaImportAll = function (d, k) { return all.AES.encrypt(d, k); };
  exports.inline = function (d, k) { return require(dependencyMap[0]).AES.encrypt(d, k); };
}, 0, [1]);

// Positive case: a stub that carries the crypto-js marker strings.
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  module.exports = {
    name: 'CryptoJS',
    header: 'Salted__',
    kdf: 'EvpKDF',
    mode: { ECB: {}, CBC: {} },
    AES: { encrypt: function (message, key, cfg) { return message; } }
  };
}, 1, []);

//// default-import.js
var _interopRequireDefault = require("interop");
Object.defineProperty(exports, "__esModule", { value: true });
exports.lock = lock;
exports.unlock = unlock;
exports.pair = pair;
var _nodeForge = _interopRequireDefault(require("node-forge"));
function lock(k, iv) {
  var c = _nodeForge.default.cipher.createCipher("AES-CBC", k, "T31|node-forge|cipher.createCipher");
  c.start({ iv: iv });
  return c;
}
function unlock(k) {
  return [1, 2].map(function (n) { return _nodeForge.default.cipher.createDecipher("3DES-CBC", k + n, "T32|node-forge|cipher.createDecipher"); });
}
function pair() { return _nodeForge.default.pki.rsa.generateKeyPair({ bits: 1024 }, "T33|node-forge|pki.rsa.generateKeyPair"); }
//// whole-require.js
const forge = require("node-forge");
const { pki } = forge;
exports.derive = function (p, s) { return forge.pkcs5.pbkdf2(p, s, 1000, 32, "T34|node-forge|pkcs5.pbkdf2"); };
exports.digest = function () { return forge.md.sha256.create("T35|node-forge|md.sha256.create"); };
exports.pair = function () { return pki.rsa.generateKeyPair(2048, "T36|node-forge|pki.rsa.generateKeyPair"); };
//// inline-require.js
exports.lock = function (k) { return require("node-forge").cipher.createCipher("AES-GCM", k, "T37|node-forge|cipher.createCipher"); };
//// star-import.js
var _interopRequireWildcard = require("wildcard");
var forge = _interopRequireWildcard(require("node-forge"));
exports.lock = function (k) { return forge.cipher.createCipher("AES-GCM", k, "T38|node-forge|cipher.createCipher"); };
//// async-long.js
var _interopRequireDefault = require("interop");
var _asyncToGenerator2 = _interopRequireDefault(require("async"));
var _nodeForge = _interopRequireDefault(require("node-forge"));
exports.sync = (0, _asyncToGenerator2.default)(function* (store) {
  var salt = yield store.salt();
  var word = yield store.word();
  var key = _nodeForge.default.pkcs5.pbkdf2(word, salt, 1000, 16, "T39|node-forge|pkcs5.pbkdf2");
  var iv = yield store.iv();
  var c = _nodeForge.default.cipher.createCipher("AES-CBC", key, "T40|node-forge|cipher.createCipher");
  c.start({ iv: iv });
  yield store.put(c.output);
});
exports.beside = function (k) { return _nodeForge.default.cipher.createDecipher("AES-CBC", k, "T74|node-forge|cipher.createDecipher"); };

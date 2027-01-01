//// deep-import.js
var _interopRequireDefault = require("interop");
Object.defineProperty(exports, "__esModule", { value: true });
exports.lock = lock;
exports.text = text;
exports.mac = mac;
var _aes = _interopRequireDefault(require("crypto-js/aes"));
var _encUtf = _interopRequireDefault(require("crypto-js/enc-utf8"));
var _sha = _interopRequireDefault(require("crypto-js/sha256"));
var _hmac = _interopRequireDefault(require("crypto-js/hmac-sha256"));
var _core = _interopRequireDefault(require("crypto-js/core"));
var _pbkdf = _interopRequireDefault(require("crypto-js/pbkdf2"));
function lock(d, k) { return _aes.default.encrypt(d, k, "T16|crypto-js|AES.encrypt"); }
function text(d, k) { return _aes.default.decrypt(d, k, "T17|crypto-js|AES.decrypt").toString(_encUtf.default); }
function mac(d, k) { return (0, _hmac.default)(d, (0, _sha.default)(k, "T18|crypto-js|SHA256"), "T19|crypto-js|HmacSHA256"); }
exports.derive = function (p, s) { return (0, _pbkdf.default)(p, s, "T20|crypto-js|PBKDF2"); };
exports.fixed = function (k) { return _core.default.enc.Hex.parse(k, "T21|crypto-js|enc.Hex.parse"); };
//// deep-require.js
const DES = require("crypto-js/tripledes");
exports.lock = function (d, k) { return DES.encrypt(d, k, "T22|crypto-js|TripleDES.encrypt"); };
exports.late = function (d, k) { return require("crypto-js/aes").encrypt(d, k, "T23|crypto-js|AES.encrypt"); };

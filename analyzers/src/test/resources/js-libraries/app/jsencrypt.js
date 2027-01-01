//// default-import.js
var _interopRequireDefault = require("interop");
Object.defineProperty(exports, "__esModule", { value: true });
exports.lock = lock;
exports.oaep = oaep;
var _jsencrypt = _interopRequireDefault(require("jsencrypt"));
function lock(d, k) {
  var crypt = new _jsencrypt.default({}, "T41|jsencrypt|new JSEncrypt");
  crypt.setPublicKey(k, "T42|jsencrypt|setPublicKey");
  return crypt.encrypt(d, "T43|jsencrypt|encrypt");
}
function oaep(d, k) {
  const crypt = new _jsencrypt.default();
  crypt.setPublicKey(k);
  if (!d) return null;
  return crypt.encryptOAEP(d, "T44|jsencrypt|encryptOAEP");
}
exports.pair = function () {
  const crypt = new _jsencrypt.default({ default_key_size: 1024 });
  return crypt.getPublicKey("T49|jsencrypt|getPublicKey");
};
//// captured.js
var _interopRequireDefault = require("interop");
var _jsencrypt = _interopRequireDefault(require("jsencrypt"));
const crypt = new _jsencrypt.default({ default_key_size: 2048 }, "T45|jsencrypt|new JSEncrypt");
exports.lock = function (d) { return crypt.encrypt(d, "T46|jsencrypt|encrypt"); };

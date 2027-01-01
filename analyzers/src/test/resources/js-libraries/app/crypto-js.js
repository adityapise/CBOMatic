//// default-import.js
var _interopRequireDefault = require("interop");
Object.defineProperty(exports, "__esModule", { value: true });
exports.seal = seal;
exports.nested = nested;
exports.derive = void 0;
var _cryptoJs = _interopRequireDefault(require("crypto-js"));
function seal(d, k) { return _cryptoJs.default.AES.encrypt(d, k, "T01|crypto-js|AES.encrypt").toString(); }
function nested(items, k) {
  return items.map(function (item) {
    return item.parts.map(function (p) { return _cryptoJs.default.AES.decrypt(p, k, "T02|crypto-js|AES.decrypt"); });
  });
}
var derive = exports.derive = function (p, s) {
  return _cryptoJs.default.PBKDF2(p, s, { keySize: 8, iterations: 1000 }, "T03|crypto-js|PBKDF2");
};
exports.mac = function (m, k) { return _cryptoJs.default.HmacSHA256(m, k, "T04|crypto-js|HmacSHA256"); };
exports.fixed = function () { return _cryptoJs.default.enc.Utf8.parse("0123456789abcdef", "T05|crypto-js|enc.Utf8.parse"); };
//// whole-require.js
const CryptoJS = require("crypto-js");
exports.des = function (d, k) { return CryptoJS.TripleDES.encrypt(d, k, { mode: CryptoJS.mode.ECB }, "T06|crypto-js|TripleDES.encrypt"); };
function _createClass(c, items) {
  for (var i = 0; i < items.length; i++) Object.defineProperty(c.prototype, items[i].key, { value: items[i].value, writable: true });
  return c;
}
var Store = function () {
  function Store(k) { this.k = k; }
  return _createClass(Store, [{ key: "digest", value: function digest(d) { return CryptoJS.SHA256(d, "T07|crypto-js|SHA256"); } }]);
}();
exports.Store = Store;
//// generator.js
const CryptoJS = require("crypto-js");
exports.steps = function* (d, k) { yield 1; const r = CryptoJS.AES.encrypt(d, k, "T08|crypto-js|AES.encrypt"); yield r; };
exports.beside = function (d, k) { return CryptoJS.AES.encrypt(d, k, "T24|crypto-js|AES.encrypt"); };
//// async.js
var _interopRequireDefault = require("interop");
var _asyncToGenerator2 = _interopRequireDefault(require("async"));
var _cryptoJs = _interopRequireDefault(require("crypto-js"));
exports.save = function () {
  var _ref = (0, _asyncToGenerator2.default)(function* (store, d, k) {
    var sealed = _cryptoJs.default.AES.encrypt(d, k, "T25|crypto-js|AES.encrypt");
    yield store.set(sealed.toString());
  });
  return function (_x, _x2, _x3) { return _ref.apply(this, arguments); };
}();
exports.beside = function (d, k) { return _cryptoJs.default.AES.encrypt(d, k, "T26|crypto-js|AES.encrypt"); };
//// inline-async.js
var _asyncToGenerator2 = require("async");
exports.save = _asyncToGenerator2(function* (store, d, k) {
  yield store.set(require("crypto-js").AES.encrypt(d, k, "T27|crypto-js|AES.encrypt").toString());
});
//// inline-require.js
var _interopRequireDefault = require("interop");
exports.a = function (d, k) { return require("crypto-js").AES.encrypt(d, k, "T09|crypto-js|AES.encrypt"); };
exports.b = function (d, k) { return _interopRequireDefault(require("crypto-js")).default.RC4.encrypt(d, k, "T10|crypto-js|RC4.encrypt"); };
//// named-import.js
Object.defineProperty(exports, "__esModule", { value: true });
exports.lock = lock;
var _cryptoJs = require("crypto-js");
function lock(d, k) { return _cryptoJs.AES.encrypt(d, k, "T11|crypto-js|AES.encrypt"); }
//// destructured.js
const { AES, MD5 } = require("crypto-js");
exports.lock = function (d, k) { return AES.encrypt(d, MD5(k, "T12|crypto-js|MD5"), "T13|crypto-js|AES.encrypt"); };
//// star-import.js
var _interopRequireWildcard = require("wildcard");
Object.defineProperty(exports, "__esModule", { value: true });
exports.lock = lock;
var CryptoJS = _interopRequireWildcard(require("crypto-js"));
function lock(d, k) { return CryptoJS.AES.encrypt(d, k, "T14|crypto-js|AES.encrypt"); }
//// handed-on.js
exports.CryptoJS = require("crypto-js");
//// through-own-module.js
var own = require("app/handed-on");
exports.lock = function (d, k) { return own.CryptoJS.AES.encrypt(d, k, "T15|crypto-js|AES.encrypt"); };
//// async-long.js
var _interopRequireDefault = require("interop");
var _asyncToGenerator2 = _interopRequireDefault(require("async"));
var _cryptoJs = _interopRequireDefault(require("crypto-js"));
exports.sync = function () {
  var _ref = (0, _asyncToGenerator2.default)(function* (store, user) {
    var key = yield store.key(user);
    var body = yield store.body(user);
    var sealed = _cryptoJs.default.AES.encrypt(body, key, "T28|crypto-js|AES.encrypt");
    yield store.put(sealed.toString(), user);
    return _cryptoJs.default.SHA256(body, "T29|crypto-js|SHA256");
  });
  return function (_x, _x2) { return _ref.apply(this, arguments); };
}();
exports.beside = function (d, k) { return _cryptoJs.default.AES.decrypt(d, k, "T30|crypto-js|AES.decrypt"); };
//// async-native.js
const CryptoJS = require("crypto-js");
const send = async function (net, items, k) {
  const out = [];
  for (const item of items) {
    const salt = await net.salt(item);
    try {
      const sealed = CryptoJS.AES.encrypt(item.text, k + salt, "T71|crypto-js|AES.encrypt");
      out.push(await net.post(sealed.toString()));
    } catch (e) {
      out.push(items.map((other) => CryptoJS.MD5(other + salt, "T72|crypto-js|MD5")));
    }
  }
  return out;
};
exports.send = send;
exports.beside = function (d, k) { return CryptoJS.DES.encrypt(d, k, "T73|crypto-js|DES.encrypt"); };

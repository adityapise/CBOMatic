//// named-import.js
var _jsencrypt = require("jsencrypt");
exports.lock = function (d, k) {
  var crypt = new _jsencrypt.JSEncrypt({}, "T47|jsencrypt|new JSEncrypt");
  crypt.setKey(k);
  return crypt.encrypt(d, "T48|jsencrypt|encrypt");
};

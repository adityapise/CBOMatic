//// calls.js
var C = require("crypto-js");
exports.a = function (d, k) { return C.AES.encrypt(d, k, "N31|a changed copy of the library"); };
exports.b = function (p, s) { return C.PBKDF2(p, s, "N32|a changed copy of the library"); };

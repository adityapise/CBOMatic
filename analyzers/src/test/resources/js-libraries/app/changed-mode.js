//// calls.js
var C = require("crypto-js");
exports.a = function (d, k) { return C.AES.encrypt(d, k, "N34|cipher-core.js is changed"); };
exports.b = function (d, k) { return C.TripleDES.decrypt(d, k, "N35|cipher-core.js is changed"); };
exports.c = function (p, s) { return C.PBKDF2(p, s, "T64|crypto-js|PBKDF2"); };

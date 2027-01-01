//// calls.js
var forge = require("node-forge");
exports.a = function () { return forge.pki.rsa.generateKeyPair("N33|rsa.js is changed"); };
exports.b = function (k) { return forge.cipher.createCipher("AES-CBC", k, "T63|node-forge|cipher.createCipher"); };

// The builds of the libraries in one file: here only so that Metro writes them too.
exports.crypto = () => require('crypto-js/crypto-js');
exports.forge = () => require('node-forge/dist/forge.min.js');
exports.forgeAll = () => require('node-forge/dist/forge.all.min.js');
exports.jsencrypt = () => require('jsencrypt/bin/jsencrypt');
exports.jsencryptMin = () => require('jsencrypt/bin/jsencrypt.min');

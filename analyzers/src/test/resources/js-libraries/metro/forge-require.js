const forge = require('node-forge');

exports.unlock = function (k) { return forge.cipher.createDecipher('AES-GCM', k, 'T31|node-forge|cipher.createDecipher'); };
exports.pair = () => require('node-forge').pki.rsa.generateKeyPair(2048, 'T32|node-forge|pki.rsa.generateKeyPair');

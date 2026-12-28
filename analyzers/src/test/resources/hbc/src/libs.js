// CBOMatic test input (Apache-2.0). node-forge and JSEncrypt call shapes. No real key.
var forge = require('node-forge');
var JSEncrypt = require('jsencrypt');

function cipherLiteral(key) {
  return forge.cipher.createCipher('AES-CBC', key);
}
function cipherVariable(key) {
  var name = 'AES-CBC';
  return forge.cipher.createCipher(name, key);
}
function cipherParameter(name, key) {
  return forge.cipher.createCipher(name, key);
}
function rsaNumber() {
  return forge.pki.rsa.generateKeyPair(2048);
}
function rsaOptions() {
  return forge.pki.rsa.generateKeyPair({ bits: 2048 });
}
function rsaEncrypt(publicKey, data) {
  var encryptor = new JSEncrypt({ default_key_size: 2048 });
  encryptor.setPublicKey(publicKey);
  return encryptor.encrypt(data);
}

module.exports = [cipherLiteral, cipherVariable, cipherParameter, rsaNumber, rsaOptions, rsaEncrypt];

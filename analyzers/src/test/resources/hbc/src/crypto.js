// CBOMatic test input (Apache-2.0). The CryptoJS shapes the Hermes reader must understand. Not a real key.
var CryptoJS = require('crypto-js');
var PUBLIC_KEY = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEPsdr88UT7KeAnp5Yi3dqXGbpQdwbHCiJfp0G+pOkSphH4XPMTM0EhyptHxG3N+ceuhnSZu4JFGa7chpAlQeiIQ==';

function encryptEcb(data) {
  var key = CryptoJS.enc.Utf8.parse('test-key-not-a-secret-0123456789');
  return CryptoJS.AES.encrypt(data, key, { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7 });
}

function encryptCbc(data, key, iv) {
  return CryptoJS.AES.encrypt(data, key, { mode: CryptoJS.mode.CBC, iv: iv });
}

function encryptDefault(data, passphrase) {
  return CryptoJS.AES.encrypt(data, passphrase);
}

module.exports = { ecb: encryptEcb, cbc: encryptCbc, plain: encryptDefault, publicKey: PUBLIC_KEY };

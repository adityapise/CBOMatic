const { JSEncrypt } = require('jsencrypt');

exports.lock = function (d, k) {
  const crypt = new JSEncrypt({ default_key_size: 2048 }, 'T51|jsencrypt|new JSEncrypt');
  crypt.setPublicKey(k);
  return crypt.encrypt(d, 'T52|jsencrypt|encrypt');
};

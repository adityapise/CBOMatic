const CryptoJS = require('crypto-js');
const { RC4 } = require('crypto-js');
const Rabbit = require('crypto-js/rabbit');

module.exports = {
  seal(d, k) { return CryptoJS.AES.encrypt(d, k, 'T11|crypto-js|AES.encrypt'); },
  part(d, k) { return RC4.encrypt(d, k, 'T12|crypto-js|RC4.encrypt'); },
  deep(d, k) { return Rabbit.encrypt(d, k, 'T13|crypto-js|Rabbit.encrypt'); },
  inline(d, k) { return require('crypto-js').AES.decrypt(d, k, 'T14|crypto-js|AES.decrypt'); },
};

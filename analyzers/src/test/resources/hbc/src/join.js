// CBOMatic test input (Apache-2.0). Values that meet after a branch, and a dense integer switch (jump table).
var CryptoJS = require('crypto-js');

function byBranch(flag, data, key) {
  var mode = flag ? CryptoJS.mode.ECB : CryptoJS.mode.CBC;
  return CryptoJS.AES.encrypt(data, key, { mode: mode });
}

function byParameter(mode, data, key) {
  return CryptoJS.AES.encrypt(data, key, { mode: mode });
}

function bySwitch(n, print) {
  switch (n) {
    case 0: print('zero'); break;
    case 1: print('one'); break;
    case 2: print('two'); break;
    case 3: print('three'); break;
    case 4: print('four'); break;
    case 5: print('five'); break;
    case 6: print('six'); break;
    case 7: print('seven'); break;
    case 8: print('eight'); break;
    case 9: print('nine'); break;
    case 10: print('ten'); break;
    case 11: print('eleven'); break;
  }
}

module.exports = [byBranch, byParameter, bySwitch];

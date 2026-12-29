// CBOMatic test input (Apache-2.0). Traps for a dataflow reader: each call gets another value than a quick look says.
var CryptoJS = require('crypto-js');

function byClosure(f, run) {
  var mode = 'ECB';
  // Handed out, so that -O cannot put the closure inline.
  run(function () { mode = 'CBC'; });
  f(mode);
}
function previous(n, f) {
  var before = null;
  for (var i = 0; i < n; i++) {
    var box = { mode: 'ECB' };
    if (before) f(before.mode);
    box.mode = 'CBC';
    before = box;
  }
}
function oneBranch(flag, f) {
  var cfg = { size: 128 };
  if (flag) cfg.mode = 'ECB';
  f(cfg.mode);
}

module.exports = [byClosure, previous, oneBranch, CryptoJS];

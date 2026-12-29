// CBOMatic test input (Apache-2.0). Values a dataflow reader must not get wrong. Not a real key.
var CryptoJS = require('crypto-js');

function loop(n, f) {
  var mode = 'ECB';
  for (var i = 0; i < n; i++) mode = 'CBC';
  f(mode);
}
function guarded(f, g) {
  var name = 'MD5';
  try { name = 'SHA1'; g(); name = 'SHA256'; } catch (e) { f(name); }
  f(name);
}
function changed(keep, f) {
  var cfg = { mode: 'CBC', size: 128, flags: [1.5, -7, 100000, true, false, null, undefined] };
  keep(cfg);
  f(cfg.mode);
}
function computed(k, f) {
  var cfg = { mode: 'CBC' };
  cfg[k] = 'ECB';
  f(cfg.mode, { outer: { inner: 'DES' }, list: ['RSA', ['EC']] }, { 1: 'one', 2.5: 'two' });
}
function pick(n) {
  switch (n) {
    case 'a': return 'AES'; case 'b': return 'DES'; case 'c': return 'RSA'; case 'd': return 'EC';
    case 'e': return 'DH'; case 'f': return 'DSA'; case 'g': return 'MD5'; case 'h': return 'SHA1';
  }
}
function concat(x, f) { f('AES-' + x); }
function six(f) { f('a', 2, 3.5, null, true, undefined); }
function captured(f) {
  var v = 'first';
  var read = function () { return v; };
  f(read);
  v = 'second';
  return read;
}

module.exports = [loop, guarded, changed, computed, pick, concat, six, captured, CryptoJS];

// CBOMatic test input (Apache-2.0). A base class, a derived class and constructor calls. The 96 compiler rejects `class`.
var forge = require('node-forge');

class Box {
  constructor(name) { this.name = name; }
  make(key) { return forge.cipher.createCipher(this.name, key); }
}
class Sealed extends Box {
  constructor(key) {
    super('AES-CBC');
    this.key = key;
  }
  seal() { return this.make(this.key); }
}

function run(key) {
  var plain = new Box('AES-ECB');
  plain.make(key);
  return new Sealed(key).seal();
}

module.exports = [Box, Sealed, run];

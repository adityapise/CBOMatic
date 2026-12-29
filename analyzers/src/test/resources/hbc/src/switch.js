// CBOMatic test input (Apache-2.0). A switch on strings, a generator with finally, an async function, a regular
// expression, a BigInt and doubles: the instructions and tables the other files do not have.
function byName(name, f) {
  switch (name) {
    case 'AES': f('one'); break;
    case 'DES': f('two'); break;
    case 'RSA': f('three'); break;
    case 'EC': f('four'); break;
    case 'DH': f('five'); break;
    case 'DSA': f('six'); break;
    case 'MD5': f('seven'); break;
    case 'SHA1': f('eight'); break;
    case 'SHA256': f('nine'); break;
    case 'RC4': f('ten'); break;
    case 'HMAC': f('eleven'); break;
    case 'ECDSA': f('twelve'); break;
    default: f('other');
  }
}

function* values(x, f) {
  try {
    yield x;
  } finally {
    f(1.5);
  }
}

async function later(x) {
  await x;
  return /ab+/g.test(x) ? 12345678901234567890n : -7 * 100000;
}

module.exports = [byName, values, later];

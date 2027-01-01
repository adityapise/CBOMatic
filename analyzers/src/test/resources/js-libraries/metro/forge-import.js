import forge from 'node-forge';
import { md } from 'node-forge';

export function lock(k) { return forge.cipher.createCipher('AES-CBC', k, 'T21|node-forge|cipher.createCipher'); }
export const pair = () => forge.pki.rsa.generateKeyPair({ bits: 1024 }, 'T22|node-forge|pki.rsa.generateKeyPair');
export const digest = () => md.sha256.create('T23|node-forge|md.sha256.create');
export async function later(store) {
  const salt = await store.salt();
  return forge.pkcs5.pbkdf2(store.word, salt, 1000, 16, 'T24|node-forge|pkcs5.pbkdf2');
}

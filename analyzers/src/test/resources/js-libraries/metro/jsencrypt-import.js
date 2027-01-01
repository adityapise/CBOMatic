import JSEncrypt from 'jsencrypt';
import { JSEncrypt as Named } from 'jsencrypt';

export function lock(d, k) {
  const crypt = new JSEncrypt({}, 'T41|jsencrypt|new JSEncrypt');
  crypt.setPublicKey(k, 'T42|jsencrypt|setPublicKey');
  return crypt.encrypt(d, 'T43|jsencrypt|encrypt');
}
export function named(d, k) {
  const crypt = new Named();
  crypt.setPublicKey(k);
  return crypt.encrypt(d, 'T44|jsencrypt|encrypt');
}

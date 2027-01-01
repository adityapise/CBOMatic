import CryptoJS from 'crypto-js';
import { DES } from 'crypto-js';
import * as All from 'crypto-js';
import AES from 'crypto-js/aes';
import sha256 from 'crypto-js/sha256';

export function seal(d, k) { return CryptoJS.AES.encrypt(d, k, 'T01|crypto-js|AES.encrypt').toString(); }
export const mac = (m, k) => CryptoJS.HmacSHA256(m, k, 'T02|crypto-js|HmacSHA256');
export function named(d, k) { return DES.encrypt(d, k, 'T03|crypto-js|DES.encrypt'); }
export function all(d, k) { return All.AES.encrypt(d, k, 'T04|crypto-js|AES.encrypt'); }
export function deep(d, k) { return AES.decrypt(d, k, 'T05|crypto-js|AES.decrypt'); }
export function hash(d) { return sha256(d, 'T06|crypto-js|SHA256'); }
export async function later(store, k) {
  const body = await store.body();
  return CryptoJS.TripleDES.encrypt(body, k, 'T07|crypto-js|TripleDES.encrypt');
}
export class Store {
  derive(p, s) { return CryptoJS.PBKDF2(p, s, { keySize: 8, iterations: 1000 }, 'T08|crypto-js|PBKDF2'); }
}

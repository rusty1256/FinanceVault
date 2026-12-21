// All encryption happens here, in the browser. Passwords and keys never leave
// this page; the server only receives ciphertext, wrapped keys and auth keys.
//
//   password --PBKDF2(600k)--> master --HKDF--> KEK  (wraps the data key)
//                                         \--> auth (proves knowledge to server)
//   data key (random AES-256) encrypts the budget; one copy is wrapped per person.

export const ITERATIONS = 600000; // OWASP recommendation for PBKDF2-SHA256
const AAD = new TextEncoder().encode('financevault:v1');
const AAD_WRAP = new TextEncoder().encode('financevault:dek');
const te = new TextEncoder();
const td = new TextDecoder();

export function b64e(bytes) {
  let s = '';
  const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

export function b64d(str) {
  const s = atob(str);
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
  return b;
}

export const newSalt = () => b64e(crypto.getRandomValues(new Uint8Array(16)));

export const normalizeName = (name) => name.normalize('NFKC').trim().toLowerCase();

/** Hash of the login name, so the server can look a person up without knowing their name. */
export async function userKeyFor(name) {
  const h = await crypto.subtle.digest('SHA-256', te.encode('financevault-user:' + normalizeName(name)));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** password -> { kek, auth }. kek can also decrypt data from the old single-key format. */
export async function deriveKeys(password, saltB64, iterations) {
  const pw = await crypto.subtle.importKey('raw', te.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const master = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: b64d(saltB64), iterations, hash: 'SHA-256' }, pw, 256);
  return { ...(await keysFromMaster(master)), master: b64e(master) };
}

/**
 * The keys that follow from the slow PBKDF2 step. The phone app keeps `master` (not the
 * password) behind the fingerprint, so unlocking there skips PBKDF2.
 */
export async function keysFromMaster(masterBits) {
  const master = typeof masterBits === 'string' ? b64d(masterBits) : masterBits;
  const hk = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey', 'deriveBits']);
  const empty = new Uint8Array(32);
  const kek = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: empty, info: te.encode('financevault-enc') },
    hk, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey', 'decrypt']);
  const authBits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: empty, info: te.encode('financevault-auth') }, hk, 256);
  return { kek, auth: b64e(authBits) };
}

export const newDataKey = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);

export async function wrapDataKey(kek, dek) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.wrapKey('raw', dek, kek, { name: 'AES-GCM', iv, additionalData: AAD_WRAP });
  return { iv: b64e(iv), ct: b64e(ct) };
}

export function unwrapDataKey(kek, { iv, ct }) {
  return crypto.subtle.unwrapKey('raw', b64d(ct), kek, { name: 'AES-GCM', iv: b64d(iv), additionalData: AAD_WRAP },
    { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export async function encryptJSON(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: AAD }, key, te.encode(JSON.stringify(obj)));
  return { iv: b64e(iv), ct: b64e(ct) };
}

export async function decryptJSON(key, { iv, ct }) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(iv), additionalData: AAD }, key, b64d(ct));
  return JSON.parse(td.decode(pt));
}

/** Everything the server needs to store for one person's login. */
export async function makeCredential(name, password, dek) {
  const salt = newSalt();
  const { kek, auth } = await deriveKeys(password, salt, ITERATIONS);
  return {
    cred: {
      userKey: await userKeyFor(name), salt, iterations: ITERATIONS, auth,
      wrap: await wrapDataKey(kek, dek),
      name: await encryptJSON(dek, name.trim()),
    },
    auth,
  };
}

// ruleid: webcrypto-pbkdf2-low-iterations
subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, base, alg, false, use);
// ok: webcrypto-pbkdf2-low-iterations
subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 }, base, alg, false, use);
// ruleid: webcrypto-pbkdf2-low-iterations
const PBKDF2_ITERATIONS = 10000;
// ruleid: webcrypto-gcm-fixed-iv
subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, key, data);
// ok: webcrypto-gcm-fixed-iv
subtle.encrypt({ name: 'AES-GCM', iv: crypto.getRandomValues(new Uint8Array(12)) }, key, data);
// ok: webcrypto-gcm-fixed-iv
subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad }, key, data);
// ruleid: webcrypto-weak-algorithm
subtle.encrypt({ name: 'AES-CBC', iv }, key, data);
// ruleid: webcrypto-weak-algorithm
subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-1', salt, iterations: 600000 }, base, alg, false, use);
async function open1(entry) {
  // ruleid: webcrypto-kdf-cost-from-data
  return derive({ salt: entry.salt, iterations: entry.iterations });
}
async function open2(entry) {
  if (!Number.isInteger(entry.iterations) || entry.iterations < MIN || entry.iterations > MAX) throw new Error('bad');
  // ok: webcrypto-kdf-cost-from-data
  return derive({ salt: entry.salt, iterations: entry.iterations });
}
const strip = (h) => h
  // ruleid: js-lazy-any-regex-quadratic
  .replace(/<!--[\s\S]*?-->/g, '')
  // ok: js-lazy-any-regex-quadratic
  .replace(/<[^>]*>/g, '');

// All cryptography goes through libsodium (spec 7.1, 13.3).
import _sodium from 'libsodium-wrappers-sumo';

await _sodium.ready;
export const sodium = _sodium;

const enc = new TextEncoder();
const dec = new TextDecoder();

export const KEY_BYTES = 32;
const NONCE_BYTES = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES; // 24

export function randomBytes(n: number): Uint8Array {
  return sodium.randombytes_buf(n);
}

export function b64u(bytes: Uint8Array): string {
  return sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
}

export function fromB64u(text: string): Uint8Array {
  return sodium.from_base64(text, sodium.base64_variants.URLSAFE_NO_PADDING);
}

/** BLAKE2b-256, optionally keyed. */
export function blake2b(data: Uint8Array | string, key?: Uint8Array): Uint8Array {
  return sodium.crypto_generichash(32, typeof data === 'string' ? enc.encode(data) : data, key ?? null);
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && sodium.memcmp(a, b);
}

/** Keys derived from the database master key. Context "PAINODE_" is internal to this implementation. */
export interface DerivedKeys {
  /** Seals every record at rest. */
  record: Uint8Array;
  /** Keys the blind index used to find a slot without storing its name in plaintext. */
  index: Uint8Array;
  /** Authenticates the request state of an in-conversation confirmation (spec 5.2.5). */
  state: Uint8Array;
}

export function deriveKeys(master: Uint8Array): DerivedKeys {
  if (master.length !== KEY_BYTES) throw new Error('The database key must be 32 bytes');
  return {
    record: sodium.crypto_kdf_derive_from_key(KEY_BYTES, 1, 'PAINODE_', master),
    index: sodium.crypto_kdf_derive_from_key(KEY_BYTES, 2, 'PAINODE_', master),
    state: sodium.crypto_kdf_derive_from_key(KEY_BYTES, 3, 'PAINODE_', master),
  };
}

/**
 * Seals a JSON value with XChaCha20-Poly1305 (IETF AEAD). The output is
 * nonce || ciphertext. `aad` binds the blob to its table and row, so a sealed
 * value cannot be moved to another row without detection.
 */
export function seal(key: Uint8Array, aad: string, value: unknown): Uint8Array {
  const nonce = randomBytes(NONCE_BYTES);
  const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(enc.encode(JSON.stringify(value)), enc.encode(aad), null, nonce, key);
  const out = new Uint8Array(nonce.length + ct.length);
  out.set(nonce, 0);
  out.set(ct, nonce.length);
  return out;
}

export function open<T>(key: Uint8Array, aad: string, blob: Uint8Array): T {
  const nonce = blob.subarray(0, NONCE_BYTES);
  const ct = blob.subarray(NONCE_BYTES);
  const pt = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, enc.encode(aad), nonce, key);
  return JSON.parse(dec.decode(pt)) as T;
}

/** Argon2id parameters for passphrase-derived keys (spec 10.1 example values). */
export const PWHASH_OPSLIMIT = 3;
export const PWHASH_MEMLIMIT = 268435456;

export function passphraseKey(passphrase: string, salt: Uint8Array, opslimit: number, memlimit: number): Uint8Array {
  return sodium.crypto_pwhash(KEY_BYTES, passphrase, salt, opslimit, memlimit, sodium.crypto_pwhash_ALG_ARGON2ID13);
}

export const utf8 = { encode: (s: string) => enc.encode(s), decode: (b: Uint8Array) => dec.decode(b) };

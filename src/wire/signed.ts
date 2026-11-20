// Signed JSON objects (spec 7.1): the signature covers the object without its
// signature members, canonicalized with RFC 8785.
import { b64u, fromB64u, sodium, utf8 } from '../crypto.ts';
import { canonicalize } from './jcs.ts';

export interface KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export function newSigningKeyPair(): KeyPair {
  const pair = sodium.crypto_sign_keypair();
  return { publicKey: pair.publicKey, privateKey: pair.privateKey };
}

export function newEncryptionKeyPair(): KeyPair {
  const pair = sodium.crypto_box_keypair();
  return { publicKey: pair.publicKey, privateKey: pair.privateKey };
}

/** The bytes a signature or MAC covers: the object without the named members, in canonical form. */
export function coveredBytes(obj: Record<string, unknown>, without: readonly string[]): Uint8Array {
  const rest: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(obj)) if (!without.includes(key)) rest[key] = value;
  return utf8.encode(canonicalize(rest));
}

export function signBytes(bytes: Uint8Array, signSk: Uint8Array): string {
  return b64u(sodium.crypto_sign_detached(bytes, signSk));
}

/** True only for a well-formed signature that verifies. Never throws. */
export function verifyBytes(bytes: Uint8Array, signature: unknown, signPk: Uint8Array): boolean {
  if (typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature) || signPk.length !== 32) return false;
  try {
    return sodium.crypto_sign_verify_detached(fromB64u(signature), bytes, signPk);
  } catch {
    return false;
  }
}

/** Returns the object with `sig` added. The object must not carry a `sig` yet. */
export function signObject<T extends Record<string, unknown>>(obj: T, signSk: Uint8Array): T & { sig: string } {
  if ('sig' in obj) throw new Error('The object is already signed');
  return { ...obj, sig: signBytes(coveredBytes(obj, ['sig']), signSk) };
}

/** Verifies `sig` over the object without `sig`. */
export function verifyObject(obj: Record<string, unknown>, signPk: Uint8Array): boolean {
  let bytes: Uint8Array;
  try {
    bytes = coveredBytes(obj, ['sig']);
  } catch {
    return false;
  }
  return verifyBytes(bytes, obj.sig, signPk);
}

/** A 32-byte public key from its base64url form, or undefined if it is not one. */
export function publicKeyFrom(text: unknown): Uint8Array | undefined {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(text)) return undefined;
  try {
    const bytes = fromB64u(text);
    return bytes.length === 32 ? bytes : undefined;
  } catch {
    return undefined;
  }
}

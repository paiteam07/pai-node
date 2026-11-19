// The recovery key and the keys derived from it (spec 7.1, 7.2).
//
//   recovery key   160 random bits, shown once as 32 Crockford base32 characters in 8 groups of 4
//   master         BLAKE2b-256(recovery key bytes)
//   identity seed  crypto_kdf_derive_from_key(32, 1, "PAIRECOV", master)  -> Ed25519 identity key
//   backup key     crypto_kdf_derive_from_key(32, 2, "PAIRECOV", master)
//   fingerprint    first 10 bytes of BLAKE2b-256(identity public key), 16 base32 characters
//   user id        "usr_" + fingerprint
import { b64u, blake2b, fromB64u, randomBytes, sodium } from './crypto.ts';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const RECOVERY_BYTES = 20;
const KDF_CONTEXT = 'PAIRECOV';

export class RecoveryKeyError extends Error {}

/** Crockford base32, most significant bits first. The input length must be a multiple of 5 bits. */
export function base32(bytes: Uint8Array): string {
  let bits = 0n;
  for (const b of bytes) bits = (bits << 8n) | BigInt(b);
  const chars = (bytes.length * 8) / 5;
  if (!Number.isInteger(chars)) throw new Error('base32 input must be a multiple of 5 bits');
  let out = '';
  for (let i = 0; i < chars; i++) {
    out = ALPHABET[Number(bits & 31n)] + out;
    bits >>= 5n;
  }
  return out;
}

function fromBase32(text: string, bytes: number): Uint8Array {
  let bits = 0n;
  for (const ch of text) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) throw new RecoveryKeyError('The recovery key contains a character that is not allowed.');
    bits = (bits << 5n) | BigInt(v);
  }
  const out = new Uint8Array(bytes);
  for (let i = bytes - 1; i >= 0; i--) {
    out[i] = Number(bits & 255n);
    bits >>= 8n;
  }
  return out;
}

/** A new recovery key: 160 bits from libsodium's random number generator. */
export function generateRecoveryKey(): string {
  return formatRecoveryKey(randomBytes(RECOVERY_BYTES));
}

export function formatRecoveryKey(bytes: Uint8Array): string {
  return base32(bytes).match(/.{4}/g)!.join('-');
}

/**
 * Reads a recovery key as a person types it: any case, with or without the
 * hyphens or spaces, and with Crockford's look-alikes accepted (O for 0, I and L for 1).
 */
export function parseRecoveryKey(text: string): Uint8Array {
  const clean = text.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (clean.length !== 32) throw new RecoveryKeyError('A recovery key has 32 characters, in 8 groups of 4.');
  return fromBase32(clean, RECOVERY_BYTES);
}

export interface Identity {
  /** `usr_` followed by the identity fingerprint. */
  user_id: string;
  fingerprint: string;
  /** The Ed25519 identity public key, base64url. */
  identity_pk: string;
}

/** What the node keeps (sealed in its store) so it can write backups and, later, sign node certificates. */
export interface IdentitySecrets extends Identity {
  identity_seed: string;
  backup_key: string;
}

export function fingerprintOf(identityPk: Uint8Array): string {
  return base32(blake2b(identityPk).subarray(0, 10));
}

/** Derives the identity and the backup key from the recovery key (spec 7.2). */
export function deriveIdentity(recoveryKey: Uint8Array): IdentitySecrets {
  if (recoveryKey.length !== RECOVERY_BYTES) throw new RecoveryKeyError('A recovery key is 160 bits.');
  const master = blake2b(recoveryKey);
  const seed = sodium.crypto_kdf_derive_from_key(32, 1, KDF_CONTEXT, master);
  const backupKey = sodium.crypto_kdf_derive_from_key(32, 2, KDF_CONTEXT, master);
  const pair = sodium.crypto_sign_seed_keypair(seed);
  const fingerprint = fingerprintOf(pair.publicKey);
  const out: IdentitySecrets = { user_id: `usr_${fingerprint}`, fingerprint, identity_pk: b64u(pair.publicKey), identity_seed: b64u(seed), backup_key: b64u(backupKey) };
  sodium.memzero(master);
  sodium.memzero(seed);
  sodium.memzero(backupKey);
  sodium.memzero(pair.privateKey);
  return out;
}

export function backupKeyOf(secrets: IdentitySecrets): Uint8Array {
  return fromB64u(secrets.backup_key);
}

export function publicIdentity(secrets: IdentitySecrets): Identity {
  return { user_id: secrets.user_id, fingerprint: secrets.fingerprint, identity_pk: secrets.identity_pk };
}

// The recovery key and the keys derived from it (spec 7.1, 7.2).
//
//   recovery key   160 random bits, shown once as 32 Crockford base32 characters in 8 groups of 4
//   master         BLAKE2b-256(recovery key bytes)
//   identity seed  crypto_kdf_derive_from_key(32, 1, "PAIRECOV", master)  -> Ed25519 identity key
//   backup root    crypto_kdf_derive_from_key(32, 2, "PAIRECOV", master)
//   backup key     crypto_kdf_derive_from_key(32, seq, "PAIBACKP", backup root), one per node certificate
//   fingerprint    first 10 bytes of BLAKE2b-256(identity public key), 16 base32 characters
//   user id        "usr_" + fingerprint
//
// The node keeps none of the first four (spec 7.2, "What the node keeps"). It derives them when
// the owner enters the recovery key, uses them to sign a node certificate, and erases them. What
// stays on the node is the identity PUBLIC key, the backup key of its current certificate, and
// the `seq_sig` of that certificate.
import { b64u, blake2b, fromB64u, randomBytes, sodium, utf8 } from './crypto.ts';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const RECOVERY_BYTES = 20;
const KDF_CONTEXT = 'PAIRECOV';
const BACKUP_KDF_CONTEXT = 'PAIBACKP';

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

export function fingerprintOf(identityPk: Uint8Array): string {
  return base32(blake2b(identityPk).subarray(0, 10));
}

// ---- the backup sequence signature (spec 10.3) --------------------------------

/** The bytes `seq_sig` covers: ASCII "PAI-BACKUP-SEQ/0.1\n", the fingerprint, "\n", and seq in decimal. */
export function seqSigMessage(fingerprint: string, seq: number): Uint8Array {
  if (!Number.isSafeInteger(seq) || seq < 1) throw new Error('A certificate seq is a positive integer below 2^53.');
  return utf8.encode(`PAI-BACKUP-SEQ/0.1\n${fingerprint}\n${seq}`);
}

/**
 * Whether the identity key signed this `seq` for backups. Only the identity
 * key can make a valid signature, so a header with a forged `seq` fails here
 * whoever wrote the file (spec 10.3).
 */
export function verifySeqSig(identityPk: string, seq: unknown, seqSig: unknown): boolean {
  if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1 || typeof seqSig !== 'string') return false;
  try {
    const pk = fromB64u(identityPk);
    const sig = fromB64u(seqSig);
    if (pk.length !== sodium.crypto_sign_PUBLICKEYBYTES || sig.length !== sodium.crypto_sign_BYTES) return false;
    return sodium.crypto_sign_verify_detached(sig, seqSigMessage(fingerprintOf(pk), seq), pk);
  } catch {
    return false;
  }
}

/** The backup key of the certificate `seq` (spec 7.2, "One backup key per certificate"). The caller erases it. */
export function backupKeyFor(backupRoot: Uint8Array, seq: number): Uint8Array {
  if (!Number.isSafeInteger(seq) || seq < 1) throw new Error('A certificate seq is a positive integer below 2^53.');
  // The subkey id is a 64-bit number. As a BigInt it is passed whole; a plain number is refused above 2^31.
  return sodium.crypto_kdf_derive_from_key(32, BigInt(seq) as unknown as number, BACKUP_KDF_CONTEXT, backupRoot);
}

// ---- everything a recovery key gives, for as long as it is needed -----------------

/**
 * The identity key and the backup root, derived from a recovery key the owner
 * just entered (or that was just generated, at setup). They live in buffers
 * so that they can be erased: call `erase()` as soon as the certificate is
 * signed or the backups are read, and never copy anything out of here into
 * the store. `withRecoveryKey` does the erasing for you.
 */
export class RecoveryKeys {
  readonly identity: Identity;
  private sk: Uint8Array;
  private root: Uint8Array;
  private erased = false;

  constructor(identity: Identity, identitySk: Uint8Array, backupRoot: Uint8Array) {
    this.identity = identity;
    this.sk = identitySk;
    this.root = backupRoot;
  }

  private live(): void {
    if (this.erased) throw new Error('The recovery key has already been erased.');
  }

  /** The Ed25519 identity private key, to sign a node certificate with. Do not keep a copy. */
  get identitySk(): Uint8Array {
    this.live();
    return this.sk;
  }

  /** `seq_sig` for the backups written under the certificate `seq` (spec 10.3). */
  seqSig(seq: number): string {
    this.live();
    return b64u(sodium.crypto_sign_detached(seqSigMessage(this.identity.fingerprint, seq), this.sk));
  }

  /** The backup key of the certificate `seq`. The caller erases it. */
  backupKey(seq: number): Uint8Array {
    this.live();
    return backupKeyFor(this.root, seq);
  }

  erase(): void {
    if (this.erased) return;
    sodium.memzero(this.sk);
    sodium.memzero(this.root);
    this.erased = true;
  }
}

/** Derives the identity key and the backup root from the identity seed and the backup root (spec 7.2). Erases the seed. */
function keysFrom(seed: Uint8Array, backupRoot: Uint8Array): RecoveryKeys {
  const pair = sodium.crypto_sign_seed_keypair(seed);
  sodium.memzero(seed);
  const fingerprint = fingerprintOf(pair.publicKey);
  return new RecoveryKeys({ user_id: `usr_${fingerprint}`, fingerprint, identity_pk: b64u(pair.publicKey) }, pair.privateKey, backupRoot);
}

/** Derives everything from the 20 recovery key bytes (spec 7.2). The caller erases the bytes and the result. */
export function openRecoveryKey(recoveryKey: Uint8Array): RecoveryKeys {
  if (recoveryKey.length !== RECOVERY_BYTES) throw new RecoveryKeyError('A recovery key is 160 bits.');
  const master = blake2b(recoveryKey);
  let seed: Uint8Array | undefined;
  try {
    seed = sodium.crypto_kdf_derive_from_key(32, 1, KDF_CONTEXT, master);
    const backupRoot = sodium.crypto_kdf_derive_from_key(32, 2, KDF_CONTEXT, master);
    return keysFrom(seed, backupRoot);
  } finally {
    sodium.memzero(master);
    if (seed) sodium.memzero(seed);
  }
}

/**
 * Runs `fn` with the keys of a recovery key the owner typed, and erases the
 * key bytes and everything derived from them when `fn` returns or throws.
 * (The typed text itself is a JavaScript string, which cannot be erased; it
 * is never stored, logged or sent anywhere.)
 */
export function withRecoveryKey<T>(text: string, fn: (keys: RecoveryKeys) => T): T {
  const bytes = parseRecoveryKey(text);
  let keys: RecoveryKeys | undefined;
  try {
    keys = openRecoveryKey(bytes);
    return fn(keys);
  } finally {
    sodium.memzero(bytes);
    keys?.erase();
  }
}

/**
 * What nodes before protocol commit 4a2acec kept sealed in their store: the
 * identity seed, and under the name `backup_key` what is now the backup root.
 * Only the migration reads this shape, to issue what the node needs and then
 * erase it (see Owner.migrateStoredIdentity).
 */
export interface LegacyIdentitySecrets extends Identity {
  identity_seed: string;
  backup_key: string;
}

/** The keys of a pre-4a2acec home, from the secrets it stored. The caller erases the result. */
export function openLegacySecrets(legacy: LegacyIdentitySecrets): RecoveryKeys {
  return keysFrom(fromB64u(legacy.identity_seed), fromB64u(legacy.backup_key));
}

/**
 * The derived values as text, for the conformance vectors and for tests that
 * need to sign as the identity. The node itself never calls this: text cannot
 * be erased. It uses `openRecoveryKey`.
 */
export interface DerivedForTests extends Identity {
  identity_seed: string;
  backup_root: string;
}

export function deriveIdentity(recoveryKey: Uint8Array): DerivedForTests {
  if (recoveryKey.length !== RECOVERY_BYTES) throw new RecoveryKeyError('A recovery key is 160 bits.');
  const master = blake2b(recoveryKey);
  const seed = sodium.crypto_kdf_derive_from_key(32, 1, KDF_CONTEXT, master);
  const backupRoot = sodium.crypto_kdf_derive_from_key(32, 2, KDF_CONTEXT, master);
  const pair = sodium.crypto_sign_seed_keypair(seed);
  const fingerprint = fingerprintOf(pair.publicKey);
  const out: DerivedForTests = { user_id: `usr_${fingerprint}`, fingerprint, identity_pk: b64u(pair.publicKey), identity_seed: b64u(seed), backup_root: b64u(backupRoot) };
  sodium.memzero(master);
  sodium.memzero(seed);
  sodium.memzero(backupRoot);
  sodium.memzero(pair.privateKey);
  return out;
}

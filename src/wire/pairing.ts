// Pairing objects and their checks (spec 7.3, 7.4, 8.2). Used by the node on
// one side and by devices on the other, so both follow the same code.
import { b64u, blake2b, fromB64u, randomBytes, sodium, utf8 } from '../crypto.ts';
import { fingerprintOf } from '../identity.ts';
import { base32Encode, normalizeTyped, randomBase32 } from './base32.ts';
import { matches, parseAs, WireFormatError } from './schema.ts';
import { coveredBytes, publicKeyFrom, signBytes, signObject, usableEncryptionKey, verifyBytes, verifyObject } from './signed.ts';
import { filterCovers, rank, type Sensitivity } from '../taxonomy.ts';
import { type GrantedAccess, type NodeCert, type PairConfirm, type PairDecline, type PairInvite, type PairRequest, type RequestedAccess, WIRE_VERSION } from './types.ts';

export const INVITE_LIFETIME_MS = 10 * 60 * 1000;
export const INVITE_PREFIX = 'pai-pair:';

export class PairingError extends Error {}

// ---- node certificate (spec 7.3) -------------------------------------------

export function buildNodeCert(fields: Omit<NodeCert, 'type' | 'v' | 'sig'>, identitySk: Uint8Array): NodeCert {
  return signObject({ type: 'node_cert' as const, v: WIRE_VERSION, ...fields }, identitySk);
}

/**
 * Checks that a node certificate is well formed, names the user its identity
 * key belongs to, and is signed by that identity key. This does not say the
 * identity is the right one: the caller compares the fingerprint or the key
 * with what it already trusts.
 */
export function verifyNodeCert(cert: unknown): cert is NodeCert {
  if (!matches('nodeCert', cert)) return false;
  const c = cert as NodeCert;
  const identityPk = publicKeyFrom(c.identity_pk);
  if (!identityPk) return false;
  if (c.user_id !== `usr_${fingerprintOf(identityPk)}`) return false;
  const nodeEncPk = publicKeyFrom(c.node_enc_pk);
  if (!nodeEncPk || !usableEncryptionKey(nodeEncPk) || !publicKeyFrom(c.node_sign_pk)) return false;
  return verifyObject(c as unknown as Record<string, unknown>, identityPk);
}

// ---- invitation ---------------------------------------------------------------

export function encodeInvitation(invite: PairInvite): string {
  return INVITE_PREFIX + b64u(utf8.encode(JSON.stringify(invite)));
}

/** Reads a scanned `pai-pair:` string. Throws PairingError if it is not a valid, unexpired invitation. */
export function decodeInvitation(text: string, nowMs: number): PairInvite {
  // Only plain spaces and line ends around a scanned or pasted code are ignored.
  const trimmed = text.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
  if (!trimmed.startsWith(INVITE_PREFIX)) throw new PairingError('This is not a PAI pairing code.');
  let json: string;
  try {
    json = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(fromB64u(trimmed.slice(INVITE_PREFIX.length)));
  } catch {
    throw new PairingError('The pairing code is damaged.');
  }
  return checkInvitation(json, nowMs);
}

function checkInvitation(json: string, nowMs: number): PairInvite {
  let invite: PairInvite;
  try {
    invite = parseAs<PairInvite>('pairInvite', json);
  } catch (err) {
    if (err instanceof WireFormatError) throw new PairingError('The pairing code is damaged.');
    throw err;
  }
  if (invite.v !== WIRE_VERSION) throw new PairingError('This pairing code is for another version of the protocol.');
  if (!(Date.parse(invite.exp) > nowMs)) throw new PairingError('This pairing code has expired. Ask for a new one.');
  const nodeEncPk = publicKeyFrom(invite.node_enc_pk);
  // The secret has the right length by the schema; it must also be the one encoding of 32 bytes.
  if (!nodeEncPk || !usableEncryptionKey(nodeEncPk) || !publicKeyFrom(invite.secret)) throw new PairingError('The pairing code is damaged.');
  return invite;
}

// ---- the 12-character pairing code and its drop (spec 7.4, 8.2) ------------------

export const PAIRING_CODE_CHARS = 12;

/** A new pairing code: 60 random bits as 12 characters, without hyphens. */
export function newPairingCode(): string {
  return randomBase32(PAIRING_CODE_CHARS);
}

export function formatPairingCode(code: string): string {
  return code.match(/.{4}/g)!.join('-');
}

/** Reads a typed pairing code. Throws PairingError unless it is 12 allowed characters. */
export function parsePairingCode(text: string): string {
  let code: string;
  try {
    code = normalizeTyped(text);
  } catch {
    throw new PairingError('A pairing code has 12 letters and digits.');
  }
  if (code.length !== PAIRING_CODE_CHARS) throw new PairingError('A pairing code has 12 letters and digits.');
  return code;
}

export interface CodeDerived {
  lookup_id: string;
  dropKey: Uint8Array;
  secret: Uint8Array;
}

function tagged(tag: string, root: Uint8Array): Uint8Array {
  const prefix = utf8.encode(tag);
  const out = new Uint8Array(prefix.length + root.length);
  out.set(prefix, 0);
  out.set(root, prefix.length);
  return out;
}

/**
 * The three values both sides derive from a pairing code (spec 8.2). `code` is
 * 12 characters, already normalized. The derivation is deliberately slow
 * (Argon2id): the relay holds the drop and its address, and with a fast hash
 * it could try codes offline or build a table for every code in advance.
 */
export function deriveFromCode(code: string): CodeDerived {
  if (!/^[0-9A-HJKMNP-TV-Z]{12}$/.test(code)) throw new PairingError('A pairing code has 12 letters and digits.');
  const root = sodium.crypto_pwhash(32, utf8.encode(code), utf8.encode('PAI-DROP-SALT-01'), 3, 2097152, sodium.crypto_pwhash_ALG_ARGON2ID13);
  const derived = {
    lookup_id: base32Encode(sodium.crypto_generichash(16, tagged('PAI-DROP-ID', root), null)),
    dropKey: blake2b(tagged('PAI-DROP-KEY', root)),
    secret: blake2b(tagged('PAI-PAIR-SECRET', root)),
  };
  sodium.memzero(root);
  return derived;
}

const NONCE_BYTES = 24;
export const DROP_MAX_BYTES = 4096;

function dropAd(lookupId: string): Uint8Array {
  return utf8.encode(`pai-drop/0.1${lookupId}`);
}

/** The body of `PUT /v1/drops/{lookup_id}`: nonce followed by the sealed invitation. */
export function sealDrop(invite: PairInvite, derived: CodeDerived, nonce: Uint8Array = randomBytes(NONCE_BYTES)): Uint8Array {
  if (nonce.length !== NONCE_BYTES) throw new Error('A drop nonce is 24 bytes');
  const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(utf8.encode(JSON.stringify(invite)), dropAd(derived.lookup_id), null, nonce, derived.dropKey);
  const body = new Uint8Array(NONCE_BYTES + ct.length);
  body.set(nonce, 0);
  body.set(ct, NONCE_BYTES);
  if (body.length > DROP_MAX_BYTES) throw new Error('The invitation is too large for a drop');
  return body;
}

/** Opens a fetched drop and returns its invitation. The invitation's secret must be the one the code derives. */
export function openDrop(body: Uint8Array, derived: CodeDerived, nowMs: number): PairInvite {
  if (body.length <= NONCE_BYTES || body.length > DROP_MAX_BYTES) throw new PairingError('No invitation was found for this code.');
  let json: string;
  try {
    const pt = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, body.subarray(NONCE_BYTES), dropAd(derived.lookup_id), body.subarray(0, NONCE_BYTES), derived.dropKey);
    json = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(pt);
  } catch {
    throw new PairingError('No invitation was found for this code.');
  }
  const invite = checkInvitation(json, nowMs);
  if (invite.secret !== b64u(derived.secret)) throw new PairingError('The invitation does not belong to this code.');
  return invite;
}

/**
 * Whether everything in `granted` was asked for in `requested`: the owner
 * approves all, some or none of a request (spec 6.4), never more. A device
 * refuses a confirmation that goes beyond what it asked for (SPEC-QUESTIONS H7).
 */
export function accessWithin(granted: { category: string; actions: string[]; max_sensitivity?: string }[], requested: RequestedAccess[]): boolean {
  // "More" is a category or an action that was not requested, or a ceiling above the requested one
  // (spec 7.4). An expiry or an auto-accept level never counts.
  return granted.every((g) => g.actions.every((action) => requested.some((r) => (r.actions as string[]).includes(action) && filterCovers(r.category, g.category)
    && rank((g.max_sensitivity ?? 'medium') as Sensitivity) <= rank(r.max_sensitivity ?? 'medium'))));
}

// ---- request, confirmation, decline (spec 7.4) -------------------------------------

const REQUEST_UNSIGNED: readonly string[] = ['mac', 'sig'];

export function buildPairRequest(fields: Omit<PairRequest, 'type' | 'v' | 'mac' | 'sig'>, signSk: Uint8Array, secret: Uint8Array): PairRequest {
  if (secret.length !== 32) throw new Error('An invitation secret is 32 bytes');
  const unsigned = { type: 'pair_request' as const, v: WIRE_VERSION, ...fields };
  const bytes = coveredBytes(unsigned, REQUEST_UNSIGNED);
  return { ...unsigned, mac: b64u(sodium.crypto_auth(bytes, secret)), sig: signBytes(bytes, signSk) };
}

/**
 * Checks a pairing request against the invitation secret (spec 7.4, step 4):
 * the MAC proves it came from whoever received the invitation, and the
 * signature proves the sender holds the signing key it names.
 */
export function verifyPairRequest(request: unknown, secret: Uint8Array): request is PairRequest {
  if (!matches('pairRequest', request) || secret.length !== 32) return false;
  const r = request as PairRequest;
  if (r.v !== WIRE_VERSION) return false;
  const signPk = publicKeyFrom(r.sign_pk);
  const encPk = publicKeyFrom(r.enc_pk);
  // The node will have to seal its answer to this key. One it cannot seal to is refused here, before the owner ever sees the request.
  if (!signPk || !encPk || !usableEncryptionKey(encPk)) return false;
  let bytes: Uint8Array;
  let mac: Uint8Array;
  try {
    bytes = coveredBytes(r as unknown as Record<string, unknown>, REQUEST_UNSIGNED);
    mac = fromB64u(r.mac);
  } catch {
    return false;
  }
  if (mac.length !== sodium.crypto_auth_BYTES) return false;
  // crypto_auth_verify compares in constant time.
  if (!sodium.crypto_auth_verify(mac, bytes, secret)) return false;
  return verifyBytes(bytes, r.sig, signPk);
}

/**
 * What binds a confirmation or a decline to the request it answers (spec
 * 7.4): BLAKE2b-256 over the request without mac and sig, canonicalized. These
 * are the bytes the request's own mac and sig cover.
 */
export function requestHash(request: PairRequest): string {
  return b64u(blake2b(coveredBytes(request as unknown as Record<string, unknown>, REQUEST_UNSIGNED)));
}

export function buildPairConfirm(fields: { device_id: string; request: string; node_cert: NodeCert; grants: GrantedAccess[]; issued_at: string }, nodeSignSk: Uint8Array): PairConfirm {
  return signObject({ type: 'pair_confirm' as const, v: WIRE_VERSION, ...fields }, nodeSignSk);
}

/**
 * The checks a device makes on a confirmation (spec 7.4, step 5): the
 * identity key signed the certificate, the identity is the one named in the
 * invitation, the node key in the certificate signed the confirmation, and
 * the confirmation answers this device's own request.
 */
export function verifyPairConfirm(confirm: unknown, inviteFingerprint: string, ownRequestHash: string): confirm is PairConfirm {
  if (!matches('pairConfirm', confirm)) return false;
  const c = confirm as PairConfirm;
  if (c.v !== WIRE_VERSION) return false;
  if (!verifyNodeCert(c.node_cert)) return false;
  if (fingerprintOf(publicKeyFrom(c.node_cert.identity_pk)!) !== inviteFingerprint) return false;
  const nodeSignPk = publicKeyFrom(c.node_cert.node_sign_pk);
  if (nodeSignPk === undefined || !verifyObject(c as unknown as Record<string, unknown>, nodeSignPk)) return false;
  return c.request === ownRequestHash;
}

const DECLINE_UNSIGNED: readonly string[] = ['mac'];

/** A decline carries a MAC under the invitation secret, because the device holds no node key at that point (spec 7.4). */
export function buildPairDecline(fields: { request: string; issued_at: string }, secret: Uint8Array): PairDecline {
  if (secret.length !== 32) throw new Error('An invitation secret is 32 bytes');
  const unsigned = { type: 'pair_decline' as const, v: WIRE_VERSION, ...fields };
  return { ...unsigned, mac: b64u(sodium.crypto_auth(coveredBytes(unsigned, DECLINE_UNSIGNED), secret)) };
}

/** A device accepts a decline only if its MAC verifies under the invitation secret and it names the device's own request. */
export function verifyPairDecline(decline: unknown, secret: Uint8Array, ownRequestHash: string): decline is PairDecline {
  if (!matches('pairDecline', decline) || secret.length !== 32) return false;
  const d = decline as PairDecline;
  if (d.v !== WIRE_VERSION || d.request !== ownRequestHash) return false;
  let mac: Uint8Array;
  let bytes: Uint8Array;
  try {
    mac = fromB64u(d.mac);
    bytes = coveredBytes(d as unknown as Record<string, unknown>, DECLINE_UNSIGNED);
  } catch {
    return false;
  }
  return mac.length === sodium.crypto_auth_BYTES && sodium.crypto_auth_verify(mac, bytes, secret);
}

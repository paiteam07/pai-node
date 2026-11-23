// Issuing node certificates (spec 7.2, 7.3).
//
// A certificate is signed by the identity key, which the node does not keep.
// So there is exactly one way to get one: hand `issueCertificate` the keys of
// a recovery key that was just generated (at setup) or just entered by the
// owner (a restore, a relay change, a node key rotation). In one transaction
// it writes the three things the node keeps from that moment:
//
//   - the certificate, with the node's own keys and inbox;
//   - the backup key of that certificate, and its `seq_sig` (spec 10.3);
//   - the mark that a backup is due, because a new certificate must reach
//     the backup folder within 10 minutes.
//
// The caller erases the recovery key and everything derived from it.
import { b64u, sodium } from './crypto.ts';
import type { RecoveryKeys } from './identity.ts';
import { timestamp } from './model.ts';
import type { Store } from './store.ts';
import { newInboxId } from './wire/base32.ts';
import { buildNodeCert } from './wire/pairing.ts';
import { normalizeRelayUrl } from './wire/relay-client.ts';
import type { NodeCert } from './wire/types.ts';

/**
 * The relay a new node uses when neither the owner nor the environment names
 * one (spec 7.2, "At setup": the node chooses its relay). This address is a
 * PLACEHOLDER: the PAI default relay does not exist yet. It is written here
 * and nowhere else; everything that needs the default goes through
 * `setupRelay`.
 */
export const DEFAULT_RELAY = 'https://relay.painetwork.net';

export class CertificateError extends Error {}

/** The relay for a node that is being set up: an explicit choice, else PAI_DEFAULT_RELAY, else the default. */
export function setupRelay(explicit?: string, env: NodeJS.ProcessEnv = process.env): string {
  const chosen = explicit !== undefined && explicit !== '' ? explicit : env.PAI_DEFAULT_RELAY !== undefined && env.PAI_DEFAULT_RELAY !== '' ? env.PAI_DEFAULT_RELAY : DEFAULT_RELAY;
  return checkedRelay(chosen);
}

export function checkedRelay(url: string): string {
  try {
    return normalizeRelayUrl(url);
  } catch {
    throw new CertificateError('A relay address must be an https URL, for example https://relay.example.');
  }
}

/** The node's own key pairs (spec 7.1). Generated at random; never in a backup. */
export interface NodeKeys {
  sign_pk: string;
  sign_sk: string;
  enc_pk: string;
  enc_sk: string;
}

export interface LinkConfig {
  relay: string;
  inbox: string;
  cert: NodeCert;
}

/**
 * What the node keeps so that it can write backups (spec 7.2): the backup key
 * of its current certificate and the identity key's signature over that
 * certificate's `seq`. Neither lets it read or write the backups of any other
 * certificate.
 */
export interface BackupCredential {
  seq: number;
  /** The backup key, base64url. */
  key: string;
  seq_sig: string;
}

/**
 * A new certificate's `seq` (spec 7.3, "Choosing seq"): the larger of the
 * previous `seq` plus 1 (or 1 at setup) and the current time in Unix seconds.
 */
export function nextSeq(previous: number | undefined, nowMs: number): number {
  const seq = Math.max((previous ?? 0) + 1, Math.floor(nowMs / 1000));
  // Far below 2^53 in practice (spec 7.3). A header that claimed more could not have been signed by the identity.
  if (!Number.isSafeInteger(seq) || seq < 1) throw new CertificateError('The certificate number is out of range.');
  return seq;
}

function newNodeKeys(): NodeKeys {
  const sign = sodium.crypto_sign_keypair();
  const enc = sodium.crypto_box_keypair();
  const keys = { sign_pk: b64u(sign.publicKey), sign_sk: b64u(sign.privateKey), enc_pk: b64u(enc.publicKey), enc_sk: b64u(enc.privateKey) };
  sodium.memzero(sign.privateKey);
  sodium.memzero(enc.privateKey);
  return keys;
}

export interface IssueOptions {
  relay: string;
  nowMs: number;
  /**
   * A `seq` the new one must exceed, besides the node's own current
   * certificate. A restoring node passes the highest `seq` among the backups
   * in the folder whose `seq_sig` verifies (spec 7.3).
   */
  previousSeq?: number;
  /**
   * True replaces both node keys (a restore, a node key rotation). False
   * keeps both (a relay change). A certificate never replaces one alone
   * (spec 7.3, "Node keys"). Keys are generated either way if the node has none.
   */
  newNodeKeys: boolean;
}

/**
 * Signs and stores a new node certificate, with a new inbox, and with it the
 * backup key and `seq_sig` for that certificate. Nothing else derived from
 * the recovery key is written. Runs in one transaction.
 */
export function issueCertificate(store: Store, recovery: RecoveryKeys, opts: IssueOptions): LinkConfig {
  const relay = checkedRelay(opts.relay);
  return store.tx(() => {
    const stored = store.getSecret<{ identity_pk: string }>('identity');
    // A certificate from another identity would cut every device off: they trust the key they paired with.
    if (stored && stored.identity_pk !== recovery.identity.identity_pk) throw new CertificateError('That is not this node\'s recovery key.');
    const existing = store.getSecret<LinkConfig>('link_config');
    const seq = nextSeq(Math.max(existing?.cert.seq ?? 0, opts.previousSeq ?? 0), opts.nowMs);
    let keys = store.getSecret<NodeKeys>('link_keys');
    if (!keys || opts.newNodeKeys) {
      keys = newNodeKeys();
      store.setSecret('link_keys', keys);
    }
    const { identity } = recovery;
    const cert = buildNodeCert({
      user_id: identity.user_id, identity_pk: identity.identity_pk, node_sign_pk: keys.sign_pk, node_enc_pk: keys.enc_pk,
      inbox: newInboxId(), relay, seq, issued_at: timestamp(opts.nowMs),
    }, recovery.identitySk);
    const config: LinkConfig = { relay, inbox: cert.inbox, cert };
    const backupKey = recovery.backupKey(seq);
    let credential: BackupCredential;
    try {
      credential = { seq, key: b64u(backupKey), seq_sig: recovery.seqSig(seq) };
    } finally {
      sodium.memzero(backupKey);
    }
    store.setSecret('identity', identity);
    store.setSecret('link_config', config);
    store.setSecret('backup_credential', credential);
    store.markBackupDue();
    return config;
  });
}

/**
 * For a home created before protocol commit 4a2acec that already has a
 * certificate: the backup key and `seq_sig` of that certificate, made from
 * the identity secret such a home still stored. The certificate itself stays
 * as it is, so paired devices notice nothing.
 */
export function credentialForExisting(store: Store, recovery: RecoveryKeys, cert: NodeCert): BackupCredential {
  if (cert.identity_pk !== recovery.identity.identity_pk) throw new CertificateError('The stored certificate belongs to another identity.');
  const backupKey = recovery.backupKey(cert.seq);
  const credential: BackupCredential = { seq: cert.seq, key: b64u(backupKey), seq_sig: recovery.seqSig(cert.seq) };
  sodium.memzero(backupKey);
  store.setSecret('backup_credential', credential);
  return credential;
}

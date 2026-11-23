// What the owner's recovery key can do with backup files, for tests: derive the backup key of
// any certificate, read a backup, and write one (as the node of that certificate would, or as
// someone who only holds one certificate's backup key would).
//
// The node itself can do none of this without the recovery key. Tests use it to look inside
// the files a node wrote, and to build the files an attacker or another node could put in the folder.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { type BackupArchive, backupFileName, type BackupHeader, decodeBackup, encodeBackup, readBackupHeader } from '../src/backup.ts';
import { fromB64u, sodium } from '../src/crypto.ts';
import { backupKeyFor, deriveIdentity, parseRecoveryKey, seqSigMessage } from '../src/identity.ts';
import type { Store } from '../src/store.ts';

export interface OwnerKeys {
  user_id: string;
  fingerprint: string;
  identity_pk: string;
  /** Every byte string derived from the recovery key, in the encodings a careless node might store: for searching stores. */
  secretForms: string[];
  backupKey(seq: number): Uint8Array;
  /** The identity key's signature over a certificate seq (spec 10.3). */
  seqSig(seq: number): string;
  header(seq: number, createdAt: string): BackupHeader;
  /** Signs any object as the identity key would sign a node certificate. */
  identitySk(): Uint8Array;
}

export function ownerKeys(recoveryKey: string): OwnerKeys {
  const bytes = parseRecoveryKey(recoveryKey);
  const d = deriveIdentity(bytes);
  const seed = fromB64u(d.identity_seed);
  const root = fromB64u(d.backup_root);
  const master = sodium.crypto_generichash(32, bytes, null);
  const sk = sodium.crypto_sign_seed_keypair(seed).privateKey;
  const forms = (b: Uint8Array): string[] => [sodium.to_base64(b, sodium.base64_variants.URLSAFE_NO_PADDING), sodium.to_base64(b, sodium.base64_variants.ORIGINAL), sodium.to_hex(b), Buffer.from(b).toString('latin1')];
  const seqSig = (seq: number): string => sodium.to_base64(sodium.crypto_sign_detached(seqSigMessage(d.fingerprint, seq), sk), sodium.base64_variants.URLSAFE_NO_PADDING);
  return {
    user_id: d.user_id,
    fingerprint: d.fingerprint,
    identity_pk: d.identity_pk,
    secretForms: [recoveryKey, recoveryKey.replace(/-/g, ''), ...forms(bytes), ...forms(master), ...forms(seed), ...forms(sk), ...forms(root)],
    backupKey: (seq) => backupKeyFor(root, seq),
    seqSig,
    header: (seq, createdAt) => ({ format: 'pai-backup', v: '0.1', fp: d.fingerprint, seq, seq_sig: seqSig(seq), created_at: createdAt }),
    identitySk: () => sk,
  };
}

/** Reads a backup the way a restore does: the header's seq names the key. */
export function openBackup(pathOrBytes: string | Uint8Array, recoveryKey: string): { header: BackupHeader; archive: BackupArchive } {
  const bytes = typeof pathOrBytes === 'string' ? readFileSync(pathOrBytes) : pathOrBytes;
  const { header } = readBackupHeader(bytes);
  return decodeBackup(bytes, ownerKeys(recoveryKey).backupKey(header.seq));
}

/**
 * Writes a backup file for `archive` under the certificate inside it, as the node holding that
 * certificate would. `createdAt` overrides the archive's time, to place the file in the folder's order.
 */
export function writeBackup(dir: string, recoveryKey: string, archive: BackupArchive, createdAt: string = archive.created_at): string {
  const keys = ownerKeys(recoveryKey);
  const seq = Number(archive.node_cert.seq);
  const dated = { ...archive, created_at: createdAt };
  const path = join(dir, backupFileName(createdAt));
  writeFileSync(path, encodeBackup(keys.header(seq, createdAt), dated, keys.backupKey(seq)));
  return path;
}

/** The backups in a folder, as paths, oldest name first. */
export function backupPaths(dir: string): string[] {
  return readdirSync(dir).filter((name) => name.endsWith('.paibak')).sort().map((name) => join(dir, name));
}

/**
 * Everything a store holds, decrypted: every row of the key-value table (settings, secrets and
 * state alike) as JSON text. A secret the node must not keep would have to show up here, or in
 * the raw files.
 */
export function everythingStored(store: Store): string {
  const rows = store.db.prepare('SELECT key, value FROM meta ORDER BY key').all() as { key: string; value: Uint8Array }[];
  return rows.map((r) => `${r.key}=${JSON.stringify(store.openValue(`meta:${r.key}`, r.value))}`).join('\n');
}

/** Fails with the form that was found, never printing the secret itself. */
export function holdsNoneOf(text: string, forms: string[]): number {
  return forms.findIndex((form) => form.length >= 16 && text.includes(form));
}

// Opening and creating a node on disk.
import { readFileSync } from 'node:fs';
import { BackupError, type BackupHeader, decodeBackup, readBackupHeader, restoreArchive, type RestoreSummary } from './backup.ts';
import { deriveKeys, sodium } from './crypto.ts';
import { backupKeyOf, deriveIdentity, parseRecoveryKey } from './identity.ts';
import { createKey, dbPath, type KeyStoreKind, loadKey, readConfig } from './keystore.ts';
import { timestamp } from './model.ts';
import { PaiNode } from './node.ts';
import { Owner } from './owner.ts';
import { Store } from './store.ts';

export interface OpenNode {
  home: string;
  store: Store;
  node: PaiNode;
  owner: Owner;
}

function open(home: string, master: Uint8Array): OpenNode {
  const keys = deriveKeys(master);
  sodium.memzero(master);
  const store = new Store(dbPath(home), keys);
  const node = new PaiNode(store);
  return { home, store, node, owner: new Owner(node) };
}

/**
 * Creates a new node in `home`: its folder, a fresh database key in the
 * chosen key store, an empty store, and the user's identity. The recovery
 * key is returned once, for the owner to write down; the node does not keep it.
 */
export function initNode(home: string, keyStore: KeyStoreKind, env: NodeJS.ProcessEnv = process.env): OpenNode & { recoveryKey: string } {
  const master = createKey(home, keyStore, timestamp(Date.now()), env);
  const opened = open(home, master);
  const { recoveryKey } = opened.owner.setupRecovery();
  return { ...opened, recoveryKey };
}

/**
 * Restores a backup into a new node in `home` (spec 7.3, steps 1 and 2). The
 * recovery key is checked against the backup's fingerprint before anything is
 * decrypted, which also catches typos. The whole backup is decrypted and
 * checked before the new node's folder is created, so a failed restore leaves
 * nothing behind.
 */
export function restoreNode(home: string, keyStore: KeyStoreKind, backupPath: string, recoveryKey: string, env: NodeJS.ProcessEnv = process.env): OpenNode & { header: BackupHeader; summary: RestoreSummary } {
  if (readConfig(home)) throw new BackupError(`A PAI node already exists in ${home}. Restore into a new, empty home.`);
  const bytes = readFileSync(backupPath);
  const { header } = readBackupHeader(bytes);
  const secrets = deriveIdentity(parseRecoveryKey(recoveryKey));
  if (secrets.fingerprint !== header.fp) {
    throw new BackupError('This recovery key does not belong to this backup. Check it for typos, or pick the backup of the right identity.');
  }
  const key = backupKeyOf(secrets);
  const { archive } = decodeBackup(bytes, key);
  sodium.memzero(key);
  const opened = open(home, createKey(home, keyStore, timestamp(Date.now()), env));
  opened.owner.adoptIdentity(secrets);
  const summary = restoreArchive(opened.store, archive);
  opened.node.audit('user', 'owner.restore', [], 'ok', { backup_created_at: header.created_at, ...summary });
  return { ...opened, header, summary };
}

/** Opens an existing node. Throws NotInitializedError, or NodeLockedError if the key is not available. */
export function openNode(home: string, env: NodeJS.ProcessEnv = process.env): OpenNode {
  return open(home, loadKey(home, env));
}

export { readConfig };

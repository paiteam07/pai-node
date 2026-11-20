// Opening and creating a node on disk.
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { BackupError, type BackupHeader, decodeBackup, readBackupHeader, restoreArchive, type RestoreSummary } from './backup.ts';
import { deriveKeys, sodium } from './crypto.ts';
import { backupKeyOf, deriveIdentity, parseRecoveryKey } from './identity.ts';
import { createKey, dbPath, keychainDelete, keychainHas, type KeyStoreKind, loadKey, readConfig } from './keystore.ts';
import { timestamp } from './model.ts';
import { restoreLink } from './link/restore.ts';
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
  if (archive.user_id !== secrets.user_id) throw new BackupError('The backup holds another identity than its header says.');
  // From here on files are created. If anything fails, remove exactly what was created, so the
  // restore can be tried again. That is only safe if none of these files was there before.
  const created = ['node.db', 'node.db-wal', 'node.db-shm', 'node.key', 'node.key.sealed', 'config.json'];
  const stray = created.find((name) => existsSync(join(home, name)));
  if (stray) throw new BackupError(`${join(home, stray)} already exists. Restore into a new, empty home.`);
  const hadKeychainEntry = keyStore === 'keychain' && keychainHas(home);
  let opened: OpenNode | undefined;
  try {
    opened = open(home, createKey(home, keyStore, timestamp(Date.now()), env));
    opened.owner.adoptIdentity(secrets);
    const summary = restoreArchive(opened.store, archive);
    restoreLink(opened.owner, archive);
    opened.node.audit('user', 'owner.restore', [], 'ok', { backup_created_at: header.created_at, ...summary });
    return { ...opened, header, summary };
  } catch (err) {
    try { opened?.store.close(); } catch { /* already closed */ }
    for (const name of created) rmSync(join(home, name), { force: true });
    if (keyStore === 'keychain' && !hadKeychainEntry) keychainDelete(home);
    throw err;
  }
}

/** Opens an existing node. Throws NotInitializedError, or NodeLockedError if the key is not available. */
export function openNode(home: string, env: NodeJS.ProcessEnv = process.env): OpenNode {
  return open(home, loadKey(home, env));
}

/** The command an MCP client runs to start this node. */
export interface ServerCommand {
  command: string;
  args: string[];
  /** Variables the command needs besides the client key and the home, for example to make a desktop app's own runtime act as Node. */
  env?: Record<string, string>;
}

/** The MCP launch configuration the owner pastes into a client, with that agent's client key. */
export function launchConfig(home: string, clientKey: string, server: ServerCommand): { mcpServers: { pai: { command: string; args: string[]; env: Record<string, string> } } } {
  return { mcpServers: { pai: { command: server.command, args: server.args, env: { ...server.env, PAI_CLIENT_KEY: clientKey, PAI_NODE_HOME: home } } } };
}

export { readConfig };

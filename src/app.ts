// Opening and creating a node on disk.
import { existsSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { BackupError, restoreArchive, type RestoreSummary } from './backup.ts';
import { setupRelay } from './certificate.ts';
import { deriveKeys, sodium } from './crypto.ts';
import { createKey, dbPath, keychainDelete, keychainHas, type KeyStoreKind, loadKey, readConfig } from './keystore.ts';
import { timestamp } from './model.ts';
import { type LinkRestore, restoreLink } from './link/restore.ts';
import { PaiNode } from './node.ts';
import { Owner } from './owner.ts';
import { prepareRestore, type RestoreChoices, type RestorePlan } from './restore.ts';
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
 * chosen key store, an empty store, the user's identity, and the node's first
 * certificate (spec 7.2, "At setup"). The recovery key is returned once, for
 * the owner to write down; the node keeps neither it nor the identity key.
 * `relay` is the relay the first certificate names; without it the node
 * takes PAI_DEFAULT_RELAY from `env`, or the default relay.
 */
export function initNode(home: string, keyStore: KeyStoreKind, env: NodeJS.ProcessEnv = process.env, opts: { relay?: string } = {}): OpenNode & { recoveryKey: string } {
  // Checked before anything is created: a relay address that is refused must not leave a home with no identity behind.
  const relay = setupRelay(opts.relay, env);
  const master = createKey(home, keyStore, timestamp(Date.now()), env);
  const opened = open(home, master);
  const { recoveryKey } = opened.owner.setupRecovery({ relay, env });
  return { ...opened, recoveryKey };
}

/** How a restore is applied, on top of the owner's choices that shaped its plan. */
export interface RestoreOptions extends RestoreChoices {
  /**
   * The token of the plan the owner reviewed (`planRestore`). If the backups
   * no longer give that plan, nothing is restored. The owner's interfaces
   * always pass it.
   */
  approved?: string;
  /**
   * The owner confirmed restoring although a newer backup could not be read
   * (spec 10.3). What that backup records is not carried over.
   */
  acceptUnreadable?: boolean;
  /** A backup folder for the new node, which then writes its first backup there at once. */
  backupDir?: string;
}

export interface Restored extends OpenNode {
  plan: RestorePlan;
  /** The header of the backup that was restored. */
  header: { created_at: string; seq: number };
  summary: RestoreSummary;
  link: LinkRestore;
}

/**
 * Restores a backup into a new node in `home` (spec 7.3, 10.3). `source` is
 * the backup folder, or one backup file in it. The plan is worked out from
 * the folder, the recovery key and the owner's choices (see restore.ts), and
 * applied in one go: the chosen backup with what newer backups carry over,
 * new node keys, a new inbox and a new certificate, and for every device the
 * certificate followed by a snapshot or by `unpaired`.
 *
 * The recovery key is checked against the backups' fingerprint before
 * anything is decrypted, which also catches typos. Everything is decrypted
 * and checked before the new node's folder is created, and what was created
 * is removed again if a later step fails, so a failed restore leaves nothing
 * behind (short of the process being killed halfway). Nothing derived from the recovery key is stored
 * except the backup key of the new certificate.
 */
export function restoreNode(home: string, keyStore: KeyStoreKind, source: string, recoveryKey: string, options: RestoreOptions = {}, env: NodeJS.ProcessEnv = process.env): Restored {
  if (readConfig(home)) throw new BackupError(`A PAI node already exists in ${home}. Restore into a new, empty home.`);
  return prepareRestore(source, recoveryKey, options, (prepared, keys) => {
    const { plan, archive } = prepared;
    if (options.approved !== undefined && options.approved !== plan.token) {
      throw new BackupError('The backups, or your choices, are not the ones you reviewed. Look at the plan again before restoring.');
    }
    if (plan.unreadable.length > 0 && options.acceptUnreadable !== true) {
      throw new BackupError(`${plan.unreadable.length} newer backup(s) cannot be read, for example because they are still syncing. What they record would not be carried over: something you forgot or removed since could come back. Wait for them, exclude them, or confirm that you want to restore without them.`);
    }
    // From here on files are created. If anything fails, remove exactly what was created, so the
    // restore can be tried again. That is only safe if none of these files was there before.
    const created = ['node.db', 'node.db-wal', 'node.db-shm', 'node.key', 'node.key.sealed', 'config.json'];
    const stray = created.find((name) => existsSync(join(home, name)));
    if (stray) throw new BackupError(`${join(home, stray)} already exists. Restore into a new, empty home.`);
    const hadKeychainEntry = keyStore === 'keychain' && keychainHas(home);
    let opened: OpenNode | undefined;
    try {
      opened = open(home, createKey(home, keyStore, timestamp(Date.now()), env));
      const { store, owner, node } = opened;
      const restored = store.tx(() => {
        const summary = restoreArchive(store, archive);
        // Before anything is sent to a device, the owner has seen the plan's device lists (spec 10.3, "Checking devices").
        const link = restoreLink(owner, keys, archive, { previousSeq: prepared.previousSeq, unpair: prepared.unpair });
        // Where each device stood when the backup was written. The streams start again, so this is only for the owner to see.
        store.setSecret('restored_from', { created_at: plan.chosen.created_at, seq: plan.chosen.seq, restored_at: timestamp(node.now()), streams: archive.streams.map(({ answered: _answered, ...position }) => position) });
        node.audit('user', 'owner.restore', [], 'ok', {
          backup_created_at: plan.chosen.created_at, backup_seq: plan.chosen.seq, newest_backup_at: plan.newest.created_at, stolen: plan.stolen !== undefined,
          ...summary, carried_over: plan.carry_over.filter((c) => !c.kept).length, left_out: plan.carry_over.filter((c) => c.kept).length,
          unreadable: plan.unreadable.length, cert_seq: link.cert_seq, reconnected: link.reconnected, unpaired: link.unpaired,
        });
        return { summary, link };
      });
      if (options.backupDir !== undefined) {
        owner.setBackupDir(options.backupDir);
        // The new certificate must reach the folder soon (spec 10.3). If this fails, the mark stays and the next start tries again.
        try { owner.backupIfDue(); } catch { /* the folder cannot be written right now */ }
      }
      return { ...opened, plan, header: { created_at: plan.chosen.created_at, seq: plan.chosen.seq }, ...restored };
    } catch (err) {
      try { opened?.store.close(); } catch { /* already closed */ }
      for (const name of created) rmSync(join(home, name), { force: true });
      if (keyStore === 'keychain' && !hadKeychainEntry) keychainDelete(home);
      throw err;
    }
  });
}

/**
 * Opens an existing node. Throws NotInitializedError, or NodeLockedError if the key is not available.
 *
 * Two things happen at every start (spec 7.2, 10.3): a home from before the
 * node stopped keeping the identity key is migrated, once; and the backup
 * folder is checked for a backup under a newer certificate, which means this
 * node has been replaced and must stop.
 */
export function openNode(home: string, env: NodeJS.ProcessEnv = process.env): OpenNode {
  const opened = open(home, loadKey(home, env));
  try {
    opened.owner.migrateStoredIdentity(env);
    opened.owner.checkReplaced();
  } catch (err) {
    opened.store.close();
    throw err;
  }
  return opened;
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

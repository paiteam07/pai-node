// Opening and creating a node on disk.
import { deriveKeys, sodium } from './crypto.ts';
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

/** Creates a new node in `home`: its folder, a fresh database key in the chosen key store, and an empty store. */
export function initNode(home: string, keyStore: KeyStoreKind, env: NodeJS.ProcessEnv = process.env): OpenNode {
  const master = createKey(home, keyStore, timestamp(Date.now()), env);
  return open(home, master);
}

/** Opens an existing node. Throws NotInitializedError, or NodeLockedError if the key is not available. */
export function openNode(home: string, env: NodeJS.ProcessEnv = process.env): OpenNode {
  return open(home, loadKey(home, env));
}

export { readConfig };

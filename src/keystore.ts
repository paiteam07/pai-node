// Where the database key lives (spec 2.2, 13.3).
//
// - keychain:   the macOS login keychain, through the system `security` tool. Default on macOS.
// - file:       <home>/node.key, readable only by the owner (0600). Default elsewhere.
// - passphrase: the key is wrapped under an Argon2id key derived from a passphrase the owner
//               supplies at start (PAI_NODE_PASSPHRASE or PAI_NODE_PASSPHRASE_FILE). Without the
//               passphrase the node runs locked and every tool answers `node_locked`.
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir, platform } from 'node:os';
import { join, resolve } from 'node:path';
import { b64u, fromB64u, KEY_BYTES, passphraseKey, PWHASH_MEMLIMIT, PWHASH_OPSLIMIT, randomBytes, sodium } from './crypto.ts';

export type KeyStoreKind = 'keychain' | 'file' | 'passphrase';

export interface NodeConfig {
  format: 'pai-node-config';
  key_store: KeyStoreKind;
  created_at: string;
}

export class NodeLockedError extends Error {
  constructor(message = 'The node is locked. The owner must unlock it.') {
    super(message);
  }
}

export class NotInitializedError extends Error {
  constructor(home: string) {
    super(`No PAI node found in ${home}. Run "pai-node init" first.`);
  }
}

const KEYCHAIN_SERVICE = 'net.painetwork.pai-node';

export function resolveHome(home?: string): string {
  return resolve(home ?? process.env.PAI_NODE_HOME ?? join(homedir(), '.pai-node'));
}

export function defaultKeyStore(): KeyStoreKind {
  return platform() === 'darwin' ? 'keychain' : 'file';
}

export function readConfig(home: string): NodeConfig | undefined {
  const path = join(home, 'config.json');
  if (!existsSync(path)) return undefined;
  return JSON.parse(readFileSync(path, 'utf8')) as NodeConfig;
}

function passphraseFromEnv(env: NodeJS.ProcessEnv): string | undefined {
  if (env.PAI_NODE_PASSPHRASE) return env.PAI_NODE_PASSPHRASE;
  if (env.PAI_NODE_PASSPHRASE_FILE) return readFileSync(env.PAI_NODE_PASSPHRASE_FILE, 'utf8').replace(/\r?\n$/, '');
  return undefined;
}

// The keychain commands go to `security -i` on stdin, so the key never appears in a process argument list.
function quote(arg: string): string {
  return `"${arg.replace(/(["\\])/g, '\\$1')}"`;
}

function keychainWrite(account: string, secret: string): void {
  execFileSync('security', ['-i'], { input: `add-generic-password -U -s ${quote(KEYCHAIN_SERVICE)} -a ${quote(account)} -l ${quote('PAI node database key')} -w ${quote(secret)}\n`, stdio: ['pipe', 'pipe', 'pipe'] });
}

function keychainRead(account: string): string | undefined {
  try {
    return execFileSync('security', ['find-generic-password', '-s', KEYCHAIN_SERVICE, '-a', account, '-w'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch {
    return undefined;
  }
}

export function keychainHas(home: string): boolean {
  return platform() === 'darwin' && keychainRead(home) !== undefined;
}

export function keychainDelete(home: string): void {
  try {
    execFileSync('security', ['delete-generic-password', '-s', KEYCHAIN_SERVICE, '-a', home], { stdio: 'ignore' });
  } catch { /* nothing stored */ }
}

interface WrappedKey {
  format: 'pai-node-wrapped-key';
  kdf: { alg: 'argon2id13'; salt: string; opslimit: number; memlimit: number };
  nonce: string;
  ct: string;
}

/** Creates the node folder, its config and a fresh database key. Fails if a node already exists there. */
export function createKey(home: string, kind: KeyStoreKind, nowIso: string, env: NodeJS.ProcessEnv = process.env): Uint8Array {
  if (readConfig(home)) throw new Error(`A PAI node already exists in ${home}`);
  mkdirSync(home, { recursive: true, mode: 0o700 });
  chmodSync(home, 0o700);
  const key = randomBytes(KEY_BYTES);
  if (kind === 'keychain') {
    if (platform() !== 'darwin') throw new Error('The keychain key store is only available on macOS. Use --key-store file or passphrase.');
    keychainWrite(home, b64u(key));
  } else if (kind === 'file') {
    writeFileSync(join(home, 'node.key'), b64u(key) + '\n', { mode: 0o600, flag: 'wx' });
  } else {
    const passphrase = passphraseFromEnv(env);
    if (!passphrase) throw new Error('Set PAI_NODE_PASSPHRASE or PAI_NODE_PASSPHRASE_FILE to create a passphrase-protected node.');
    const salt = randomBytes(sodium.crypto_pwhash_SALTBYTES);
    const nonce = randomBytes(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const kek = passphraseKey(passphrase, salt, PWHASH_OPSLIMIT, PWHASH_MEMLIMIT);
    const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(key, 'pai-node-wrapped-key', null, nonce, kek);
    sodium.memzero(kek);
    const wrapped: WrappedKey = { format: 'pai-node-wrapped-key', kdf: { alg: 'argon2id13', salt: b64u(salt), opslimit: PWHASH_OPSLIMIT, memlimit: PWHASH_MEMLIMIT }, nonce: b64u(nonce), ct: b64u(ct) };
    writeFileSync(join(home, 'node.key.sealed'), JSON.stringify(wrapped) + '\n', { mode: 0o600, flag: 'wx' });
  }
  const config: NodeConfig = { format: 'pai-node-config', key_store: kind, created_at: nowIso };
  writeFileSync(join(home, 'config.json'), JSON.stringify(config, null, 2) + '\n', { mode: 0o600 });
  return key;
}

/** Loads the database key. Throws NodeLockedError if the owner has to unlock the node first. */
export function loadKey(home: string, env: NodeJS.ProcessEnv = process.env): Uint8Array {
  const config = readConfig(home);
  if (!config) throw new NotInitializedError(home);
  if (config.key_store === 'keychain') {
    const secret = keychainRead(home);
    if (!secret) throw new NodeLockedError('The database key is not available from the keychain. Unlock the keychain and try again.');
    return fromB64u(secret);
  }
  if (config.key_store === 'file') {
    const path = join(home, 'node.key');
    if (!existsSync(path)) throw new NodeLockedError('The database key file is missing.');
    return fromB64u(readFileSync(path, 'utf8').trim());
  }
  const passphrase = passphraseFromEnv(env);
  if (!passphrase) throw new NodeLockedError('The node is locked. Start it with the passphrase to unlock it.');
  const wrapped = JSON.parse(readFileSync(join(home, 'node.key.sealed'), 'utf8')) as WrappedKey;
  const kek = passphraseKey(passphrase, fromB64u(wrapped.kdf.salt), wrapped.kdf.opslimit, wrapped.kdf.memlimit);
  try {
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, fromB64u(wrapped.ct), 'pai-node-wrapped-key', fromB64u(wrapped.nonce), kek);
  } catch {
    throw new NodeLockedError('The passphrase does not unlock this node.');
  } finally {
    sodium.memzero(kek);
  }
}

export function dbPath(home: string): string {
  return join(home, 'node.db');
}

// Device state in one file, for the simulated device and for trying things out.
// The file holds private keys. A product keeps them in its own key store.
import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { type DeviceState, type DeviceStorage, StaleStateError } from './device.ts';

const LOCK_WAIT_MS = 10_000;
/** A lock file older than this was left by a process that died while saving. */
const LOCK_STALE_MS = 30_000;

function sleep(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Runs `fn` as the only process saving this file: a lock file beside it is created, which fails if it
 * is already there. Without it two processes could both read revision n and both write n + 1.
 */
function locked<T>(path: string, fn: () => T): T {
  // Not ".lock": the Python and Dart SDKs keep a file of that name in place and lock it another way.
  const lock = `${path}.writing`;
  const started = Date.now();
  for (;;) {
    try {
      closeSync(openSync(lock, 'wx', 0o600));
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
      try {
        if (Date.now() - statSync(lock).mtimeMs > LOCK_STALE_MS) unlinkSync(lock);
      } catch { /* the other process has just finished */ }
      if (Date.now() - started > LOCK_WAIT_MS) throw new Error('The device state file is locked by another process.');
      sleep(5);
    }
  }
  try {
    return fn();
  } finally {
    try {
      unlinkSync(lock);
    } catch { /* already gone */ }
  }
}

export class FileStorage implements DeviceStorage {
  private readonly path: string;

  constructor(path: string) {
    this.path = path;
  }

  async load(): Promise<DeviceState | undefined> {
    if (!existsSync(this.path)) return undefined;
    return JSON.parse(readFileSync(this.path, 'utf8')) as DeviceState;
  }

  async save(state: DeviceState): Promise<void> {
    // The folder is made if it is not there, for the owner of the process only.
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    locked(this.path, () => this.write(state));
  }

  private write(state: DeviceState): void {
    // Only the next revision may replace what is stored: an instance working from an older copy is refused.
    if (existsSync(this.path)) {
      const stored = JSON.parse(readFileSync(this.path, 'utf8')) as DeviceState;
      if ((state.rev ?? 0) !== (stored.rev ?? 0) + 1) throw new StaleStateError();
    }
    // A process that died while saving left its half-written copy, keys included. Nobody else is writing now.
    const name = basename(this.path);
    for (const other of readdirSync(dirname(this.path))) {
      if (other.startsWith(`${name}.`) && other.endsWith('.tmp')) {
        try {
          unlinkSync(join(dirname(this.path), other));
        } catch { /* already gone */ }
      }
    }
    // Written beside the file and moved into place, so a crash never leaves half a state.
    const temp = `${this.path}.${process.pid}.tmp`;
    const fd = openSync(temp, 'w', 0o600);
    try {
      writeSync(fd, JSON.stringify(state));
      // On disk before it takes the old file's place: relay messages are acknowledged right after this returns.
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    chmodSync(temp, 0o600);
    renameSync(temp, this.path);
    // The rename itself is made durable too, where the system lets a folder be synced.
    try {
      const dir = openSync(dirname(this.path), 'r');
      try {
        fsyncSync(dir);
      } finally {
        closeSync(dir);
      }
    } catch { /* not on this system */ }
  }
}

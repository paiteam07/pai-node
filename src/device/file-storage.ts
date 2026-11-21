// Device state in one file, for the simulated device and for trying things out.
// The file holds private keys. A product keeps them in its own key store.
import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from 'node:fs';
import { dirname } from 'node:path';
import { type DeviceState, type DeviceStorage, StaleStateError } from './device.ts';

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
    // Only the next revision may replace what is stored: an instance working from an older copy is refused.
    if (existsSync(this.path)) {
      const stored = JSON.parse(readFileSync(this.path, 'utf8')) as DeviceState;
      if ((state.rev ?? 0) !== (stored.rev ?? 0) + 1) throw new StaleStateError();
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
  }
}

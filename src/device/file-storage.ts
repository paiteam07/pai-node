// Device state in one file, for the simulated device and for trying things out.
// The file holds private keys. A product keeps them in its own key store.
import { chmodSync, existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import type { DeviceState, DeviceStorage } from './device.ts';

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
    // Written beside the file and moved into place, so a crash never leaves half a state.
    const temp = `${this.path}.tmp`;
    writeFileSync(temp, JSON.stringify(state), { mode: 0o600 });
    chmodSync(temp, 0o600);
    renameSync(temp, this.path);
  }
}

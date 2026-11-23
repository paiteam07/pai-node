// A whole link on one machine for tests: a node with its link and worker, a real relay on a
// loopback port, and devices built with the SDK. Everything shares one clock.
import assert from 'node:assert/strict';
import { type DeviceEvent, type DeviceProfile, MemoryStorage, PaiDevice } from '../src/device/device.ts';
import { Link } from '../src/link/link.ts';
import { LinkWorker } from '../src/link/worker.ts';
import type { Principal } from '../src/model.ts';
import type { GrantInput } from '../src/owner.ts';
import { Relay, type RelayLimits } from '../src/relay/server.ts';
import { RelayClient } from '../src/wire/relay-client.ts';
import type { RequestedAccess } from '../src/wire/types.ts';
import { makeNode, type TestNode } from './helpers.ts';

export const RELAY_URL = 'https://relay.pai.test';

const OPEN: Partial<RelayLimits> = { requestsPerMinute: 1e9, deliveriesPerInboxPerMinute: 1e9, dropLookupsPerMinute: 1e9, dropsPerHour: 1e9, inboxesPerHour: 1e9 };

export const GLASSES: DeviceProfile = { kind: 'device', device_category: 'ai_glasses', maker: 'Example Maker', model: 'Model A', name: 'My glasses' };
export const CLOUD: DeviceProfile = { kind: 'cloud', device_category: 'ai_desk_device', maker: 'Example Maker', model: 'Desk One', name: 'Desk One' };

export interface TestDevice {
  device: PaiDevice;
  storage: MemoryStorage;
  /** Syncs, confirms the events as handled, and returns them. Fails the test if the relay could not be reached. */
  sync(): Promise<DeviceEvent[]>;
}

export interface LinkBench {
  t: TestNode;
  /** The node's recovery key, as the owner wrote it down at setup. The node does not have it. */
  recoveryKey: string;
  link: Link;
  worker: LinkWorker;
  relay: Relay;
  base: string;
  devMap: Map<string, string>;
  /** Set `down` to make every request to the relay fail, for the node and the devices alike. */
  net: { down: boolean };
  /** A relay client, for looking into inboxes the way a relay operator or an attacker on the relay could. */
  client: RelayClient;
  newDevice(profile?: DeviceProfile): Promise<TestDevice>;
  /** Runs the whole pairing with the QR path and the owner approving exactly `grants` (default: what was asked for). */
  pair(request: RequestedAccess[], opts?: { profile?: DeviceProfile; grants?: GrantInput[] }): Promise<TestDevice & { principal: Principal; events: DeviceEvent[] }>;
  /** One worker pass, which must succeed. */
  tick(): Promise<void>;
  close(): Promise<void>;
}

export async function linkBench(opts: { limits?: Partial<RelayLimits> } = {}): Promise<LinkBench> {
  const t = makeNode();
  const relay = new Relay({ dbPath: ':memory:', now: () => t.now(), limits: { ...OPEN, ...opts.limits } });
  const { port } = await relay.listen(0);
  const base = `http://127.0.0.1:${port}`;
  const devMap = new Map([[RELAY_URL, base]]);
  // The relay is chosen at setup: the node's first certificate names it (spec 7.2).
  const { recoveryKey } = t.owner.setupRecovery({ relay: RELAY_URL });
  const link = new Link(t.owner);
  const net = { down: false };
  const netFetch: typeof fetch = (...args) => (net.down ? Promise.reject(new Error('network down')) : fetch(...args));
  const worker = new LinkWorker(link, t.node, { devMap, pollEveryMs: 0, fetch: netFetch });
  const client = new RelayClient(RELAY_URL, { devMap, now: () => t.now() });

  const tick = async (): Promise<void> => {
    const report = await worker.tick();
    assert.equal(report.problem, undefined, `worker problem: ${report.problem}`);
    assert.ok(report.active, 'the worker should hold the lease');
  };
  const newDevice = async (profile: DeviceProfile = GLASSES): Promise<TestDevice> => {
    const storage = new MemoryStorage();
    const device = await PaiDevice.open({ storage, profile, devMap, now: () => t.now(), fetch: netFetch });
    return {
      device,
      storage,
      async sync() {
        const result = await device.sync();
        assert.equal(result.problem, undefined, `device sync problem: ${result.problem}`);
        // The product in these tests acts on events at once.
        await device.handled(result.token);
        return result.events;
      },
    };
  };
  return {
    t, recoveryKey, link, worker, relay, base, devMap, net, client, newDevice, tick,
    async pair(request, o = {}) {
      const d = await newDevice(o.profile);
      const invite = link.createInvite('qr');
      await tick();
      await d.device.pair({ invitation: link.presentation(link.getInvite(invite.id)!).qr!, request });
      await tick();
      const principal = link.approve(invite.id, { grants: o.grants ?? request.map((r) => ({ category: r.category, actions: r.actions })) });
      await tick();
      const events = await d.sync();
      await tick();
      return { ...d, principal, events };
    },
    async close() {
      await worker.stop();
      await relay.close();
      t.store.close();
    },
  };
}

export function eventsOf<K extends DeviceEvent['type']>(events: DeviceEvent[], type: K): Extract<DeviceEvent, { type: K }>[] {
  return events.filter((e): e is Extract<DeviceEvent, { type: K }> => e.type === type);
}

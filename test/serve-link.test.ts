// The node as the owner and an AI client run it, with a real relay and a device built with the SDK:
// the server an AI client starts passes a forget on to devices by itself (spec 3.5, step 4), and the
// command line shows what a pairing request asks for, and whether a removed device confirmed (7.4, 7.6).
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { initNode, openNode } from '../src/app.ts';
import { type DeviceEvent, MemoryStorage, PaiDevice } from '../src/device/device.ts';
import { Link } from '../src/link/link.ts';
import { LinkWorker } from '../src/link/worker.ts';
import { Relay } from '../src/relay/server.ts';
import { GLASSES, RELAY_URL } from './link-helpers.ts';

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const run = promisify(execFile);

describe('the node run by its owner and by an AI client, with a device paired', () => {
  let relay: Relay;
  let devMap: Map<string, string>;
  let env: Record<string, string>;
  let home: string;
  const clients: Client[] = [];

  before(async () => {
    relay = new Relay({ dbPath: ':memory:', limits: { requestsPerMinute: 1e9, deliveriesPerInboxPerMinute: 1e9, dropLookupsPerMinute: 1e9, dropsPerHour: 1e9, inboxesPerHour: 1e9 } });
    const { port } = await relay.listen(0);
    devMap = new Map([[RELAY_URL, `http://127.0.0.1:${port}`]]);
    home = join(mkdtempSync(join(tmpdir(), 'pai-node-serve-link-')), 'home');
    // The relay of these tests is the one on this machine: nothing leaves it.
    env = { PATH: process.env.PATH ?? '', PAI_NODE_HOME: home, PAI_DEFAULT_RELAY: RELAY_URL, PAI_RELAY_DEV_MAP: `${RELAY_URL}=http://127.0.0.1:${port}`, PAI_LINK_MS: '150' };
    initNode(home, 'file', {}, { relay: RELAY_URL }).store.close();
  });
  after(async () => {
    await Promise.all(clients.map((c) => c.close().catch(() => undefined)));
    await relay.close();
  });

  const cli = async (...args: string[]): Promise<string> => (await run(process.execPath, [CLI, ...args], { env, encoding: 'utf8' })).stdout;
  /** Opens the node in this process for a moment, as the PAI app would, and passes messages both ways. */
  const withNode = async <T>(fn: (n: ReturnType<typeof openNode>, link: Link, tick: () => Promise<void>) => Promise<T>): Promise<T> => {
    const n = openNode(home, {});
    const link = new Link(n.owner);
    const worker = new LinkWorker(link, n.node, { devMap, pollEveryMs: 0 });
    try {
      return await fn(n, link, async () => {
        const report = await worker.tick();
        assert.equal(report.problem, undefined);
        assert.ok(report.active);
      });
    } finally {
      await worker.stop();
      n.store.close();
    }
  };
  const newDevice = async (): Promise<PaiDevice> => PaiDevice.open({ storage: new MemoryStorage(), profile: { ...GLASSES, maker: 'Acme‮ Corp', model: 'One', name: 'Desk glasses' }, devMap });
  const synced = async (device: PaiDevice): Promise<DeviceEvent[]> => {
    const result = await device.sync();
    assert.equal(result.problem, undefined);
    await device.handled(result.token);
    return result.events;
  };
  const until = async (what: string, done: () => Promise<boolean>): Promise<void> => {
    const deadline = Date.now() + 15_000;
    while (!(await done())) {
      if (Date.now() > deadline) assert.fail(`timed out waiting: ${what}`);
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  };

  it('shows a pairing request with quoted values and the ceilings it asks for, and pairs with exactly those by default', async () => {
    const device = await newDevice();
    const inviteId = await withNode(async (_n, link, tick) => {
      const invite = link.createInvite('qr');
      await tick();
      await device.pair({ invitation: link.presentation(link.getInvite(invite.id)!).qr!, request: [{ category: 'interest.*', actions: ['read', 'propose'] }, { category: 'place.home', actions: ['read'], max_sensitivity: 'high' }] });
      await tick();
      return invite.id;
    });
    const shown = await cli('device', 'requests');
    // What the device says about itself is quoted, with the direction-changing character removed.
    assert.match(shown, /name “Desk glasses” — AI glasses, maker “Acme Corp”, model “One”/);
    assert.match(shown, /asks for: interest\.\*:read,propose \(up to medium\) {2}place\.home:read \(up to high\)/);
    assert.match(shown, /What this device reads may be sent to “Acme Corp”’s AI service to answer you\./);
    // The owner cannot give a higher ceiling than was asked for.
    await assert.rejects(cli('device', 'approve', inviteId, '--yes', '--grant', 'interest.*:read:high'), /no higher sensitivity ceiling/);
    const approved = await cli('device', 'approve', inviteId, '--yes');
    assert.match(approved, /It will get: interest\.\*  read,propose  \(reads up to medium, auto-accepts up to medium\); place\.home  read  \(reads up to high, auto-accepts up to medium\)/);
    await until('the device is paired', async () => (await synced(device), device.status === 'paired'));

    // An agent's server, started the way an AI client starts it, is the only process that keeps the node open.
    const added = await withNode(async (n, _link, tick) => {
      const agent = n.owner.addAgent('Assistant', [{ category: 'interest.*', actions: ['read', 'propose'] }]);
      await tick();
      return agent;
    });
    const client = new Client({ name: 'pai-node-tests', version: '0.0.0' }, { versionNegotiation: { mode: { pin: '2026-07-28' } } });
    await client.connect(new StdioClientTransport({ command: process.execPath, args: [CLI, 'serve'], env: { ...env, PAI_CLIENT_KEY: added.clientKey }, stderr: 'ignore' }));
    clients.push(client);
    const call = async (name: string, args: Record<string, unknown>): Promise<any> => ((await client.callTool({ name, arguments: args })) as { structuredContent: any }).structuredContent;
    const saved = await call('memory_propose', { category: 'interest.music', content: 'The user likes jazz.' });
    assert.equal(saved.status, 'accepted');
    // The server passes the new memory on to the device by itself.
    await until('the device holds the memory', async () => (await synced(device), device.memories().some((m) => m.id === saved.id)));

    // Forgetting through the agent: the answer says where it stands, and the tombstone goes out with no interface open.
    await until('the node knows the device holds it', async () => (await call('memory_get', { id: saved.id })).memory !== undefined && (await synced(device), true));
    const forgotten = await call('memory_forget', { id: saved.id });
    assert.deepEqual([forgotten.status, forgotten.devices_notified, forgotten.message], ['forgotten', 1, 'Forgotten. Removing it from 1 device.']);
    let purged: DeviceEvent[] = [];
    await until('the device is told to delete it', async () => {
      purged = (await synced(device)).filter((e) => e.type === 'purge');
      return purged.length > 0;
    });
    assert.deepEqual(purged.map((e) => (e as { ids: string[] }).ids), [[saved.id]]);
    assert.ok(!device.memories().some((m) => m.id === saved.id));
    await client.close();

    // Removing the device: its grants end at once, and the list says whether it confirmed.
    const listed = await cli('device', 'list');
    const id = /^(dev_[0-9A-Z]{26})/m.exec(listed)![1];
    assert.match(await cli('device', 'remove', id, '--yes'), /Removed\. It can no longer read or propose/);
    assert.match(await cli('device', 'list'), new RegExp(`No devices are paired\\.\\nRemoved:\\n  ${id}  Desk glasses — AI glasses: told to delete everything on .*; it has not confirmed yet`));
    assert.deepEqual((await synced(device)).map((e) => e.type), ['purge', 'unpaired']);
    await synced(device);
    await withNode(async (_n, _link, tick) => { await tick(); });
    assert.match(await cli('device', 'list'), new RegExp(`${id}  Desk glasses — AI glasses: confirmed on .* that it deleted everything`));
  });

  it('lists the memories derived from a forgotten one', async () => {
    const ids = await withNode(async (n) => {
      const base = n.owner.addMemory({ category: 'preference.food', content: 'The user eats no meat.' });
      const derived = n.owner.addMemory({ category: 'preference.food', content: 'The user is a vegetarian.', derived_from: [base.id] });
      return { base: base.id, derived: derived.id };
    });
    assert.match(await cli('memory', 'derived'), /No memory is derived from a forgotten one\./);
    const out = await cli('memory', 'forget', ids.base, '--yes');
    assert.match(out, /These memories say they were derived from it\. They were not forgotten\./);
    assert.ok(out.includes(ids.derived));
    assert.ok((await cli('memory', 'derived')).includes(`derived from forgotten: ${ids.base}`));
  });
});

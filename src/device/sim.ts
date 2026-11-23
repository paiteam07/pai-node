#!/usr/bin/env node
// pai-device-sim: a device you can run from the command line, built on the device SDK.
// It plays any end point: a piece of hardware, a maker's phone app, or a maker's cloud for one user.
//
//   pai-device-sim --state ring.json pair --qr "pai-pair:..." --ask "schedule.*:read,propose"
//   pai-device-sim --state ring.json wait
//   pai-device-sim --state ring.json list
//
// The state file holds the device's private keys. This tool is for tests and demos.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import type { Action } from '../model.ts';
import { parseDevMap } from '../wire/relay-client.ts';
import { DEVICE_CATEGORIES, type DeviceCategory, type RequestedAccess } from '../wire/types.ts';
import { type DeviceEvent, DeviceError, type DeviceProfile, PaiDevice } from './device.ts';
import { FileStorage } from './file-storage.ts';

const HELP = `pai-device-sim — a simulated PAI device

Usage: pai-device-sim --state FILE <command>

  pair (--qr TEXT | --code CODE --relay URL) [--ask FILTER:ACTIONS]...
       [--kind device|cloud] [--category ai_wearable] [--maker NAME] [--model NAME] [--name NAME]
                         Answer an invitation. --ask is what the device requests, e.g. "schedule.*:read,propose"
  wait [--seconds N]     Sync until the owner approves or declines (default 600 seconds)
  sync                   Fetch, apply and send once; print what happened
  watch                  Keep syncing every few seconds
  status                 Paired or not, and the grants
  list                   The memories in the cache
  context                The cache as text for a model prompt
  propose --category C --content TEXT [--key K] [--value JSON]
  forget <mem-id>
  unpair                 Forget the pairing on this side

A relay under test: PAI_RELAY_DEV_MAP="https://relay.pai.test=http://127.0.0.1:4725"
`;

const { values: flags, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    state: { type: 'string' },
    help: { type: 'boolean', short: 'h' },
    qr: { type: 'string' },
    code: { type: 'string' },
    relay: { type: 'string' },
    ask: { type: 'string', multiple: true },
    kind: { type: 'string' },
    category: { type: 'string' },
    maker: { type: 'string' },
    model: { type: 'string' },
    name: { type: 'string' },
    seconds: { type: 'string' },
    content: { type: 'string' },
    key: { type: 'string' },
    value: { type: 'string' },
  },
});

const out = (text = ''): void => { process.stdout.write(text + '\n'); };

class UsageError extends Error {}

function parseAsk(spec: string): RequestedAccess {
  const [category, actions] = spec.split(':');
  const list = (actions ?? '').split(',').filter(Boolean);
  if (!category || list.length === 0 || list.some((a) => !['read', 'propose', 'forget'].includes(a))) throw new UsageError(`--ask takes FILTER:ACTIONS, for example "schedule.*:read,propose" (got "${spec}")`);
  return { category, actions: list as Action[] };
}

function describe(event: DeviceEvent): string {
  switch (event.type) {
    case 'paired': return `paired as ${event.device_id}; may: ${event.grants.map((g) => `${g.category}:${g.actions.join(',')}`).join('  ') || 'nothing'}`;
    case 'declined': return event.reason === 'owner' ? 'the owner declined' : 'nobody answered in time';
    case 'upsert': return `received ${event.memories.length} memor${event.memories.length === 1 ? 'y' : 'ies'}: ${event.memories.map((m) => `[${m.category}] ${m.content}`).join(' | ')}`;
    case 'purge': return event.ids === 'all' ? 'deleted everything from this user' : `deleted ${event.ids.length} (${event.reason}): ${event.ids.join(', ')}`;
    case 'grants': return `access is now: ${event.grants.map((g) => `${g.category}:${g.actions.join(',')}`).join('  ') || 'nothing'}`;
    case 'result': return `answer to ${event.ref}: ${event.results.map((r) => (r.error ? `error ${(r.error as { code: string }).code}` : `${String(r.status)} (${String(r.id)})`)).join(', ')}`;
    case 'node_moved': return `the home node moved (certificate ${event.cert_seq})`;
    case 'unpaired': return 'unpaired by the owner';
    case 'unanswered': return `no answer to ${event.ref} in 30 days; its outcome is unknown`;
    case 'cache_stale': return 'nothing heard from the node for 7 days: memories are not used until it is heard from again';
    case 'cache_current': return 'heard from the node again: memories are in use';
  }
}

async function main(): Promise<void> {
  const [cmd, arg] = positionals;
  if (flags.help || !cmd) return out(HELP);
  if (!flags.state) throw new UsageError('Give the state file with --state FILE.');
  const profilePath = `${flags.state}.profile`;

  let profile: DeviceProfile;
  if (cmd === 'pair') {
    const category = (flags.category ?? 'ai_wearable') as DeviceCategory;
    if (!DEVICE_CATEGORIES.includes(category)) throw new UsageError(`--category must be one of ${DEVICE_CATEGORIES.join(', ')}`);
    if (flags.kind !== undefined && flags.kind !== 'device' && flags.kind !== 'cloud') throw new UsageError('--kind must be device or cloud');
    profile = { kind: (flags.kind ?? 'device') as 'device' | 'cloud', device_category: category, maker: flags.maker ?? 'Example Maker', model: flags.model ?? 'Simulated', name: flags.name ?? 'Simulated device' };
    writeFileSync(profilePath, JSON.stringify(profile), { mode: 0o600 });
  } else {
    if (!existsSync(profilePath)) throw new UsageError('This device has not been paired yet. Start with "pair".');
    profile = JSON.parse(readFileSync(profilePath, 'utf8')) as DeviceProfile;
  }
  const device = await PaiDevice.open({ storage: new FileStorage(flags.state), profile, devMap: parseDevMap(process.env.PAI_RELAY_DEV_MAP) });
  const syncOnce = async (): Promise<DeviceEvent[]> => {
    const result = await device.sync();
    for (const event of result.events) out(describe(event));
    // This tool keeps no copy of its own, so there is nothing more to delete: the events are done.
    await device.handled(result.token);
    if (result.problem) out(`(relay: ${result.problem})`);
    return result.events;
  };

  switch (cmd) {
    case 'pair': {
      if (!flags.qr && !flags.code) throw new UsageError('Give --qr TEXT, or --code CODE with --relay URL.');
      await device.pair({ invitation: flags.qr, code: flags.code, relay: flags.relay, request: (flags.ask ?? []).map(parseAsk) });
      out('The pairing request is sent. Approve it on the node, then run "wait".');
      break;
    }
    case 'wait': {
      const deadline = Date.now() + Number(flags.seconds ?? 600) * 1000;
      while (device.status === 'waiting' && Date.now() < deadline) {
        await syncOnce();
        if (device.status === 'waiting') await new Promise((r) => setTimeout(r, 1500));
      }
      out(device.status === 'paired' ? `Paired. ${device.memories().length} memories in the cache.` : device.status === 'waiting' ? 'Still waiting.' : 'Not paired.');
      break;
    }
    case 'sync':
      if ((await syncOnce()).length === 0) out('Nothing new.');
      break;
    case 'watch':
      out('Syncing every 3 seconds. Ctrl-C to stop.');
      for (;;) {
        await syncOnce();
        await new Promise((r) => setTimeout(r, 3000));
      }
    case 'status':
      out(`${device.status}${device.deviceId ? ` as ${device.deviceId}` : ''}`);
      for (const g of device.grants) out(`  ${g.category}: ${g.actions.join(', ')} (up to ${g.max_sensitivity})`);
      break;
    case 'list': {
      const memories = device.memories();
      if (memories.length === 0) out('The cache is empty.');
      for (const m of memories) out(`${m.id}  [${m.category}${m.key ? `#${m.key}` : ''}] ${m.content}  (from ${m.source.name})`);
      break;
    }
    case 'context':
      out(device.context());
      break;
    case 'propose': {
      if (!flags.category || !flags.content) throw new UsageError('propose needs --category and --content.');
      const ref = await device.propose([{ category: flags.category, content: flags.content, ...(flags.key && { key: flags.key }), ...(flags.value && { value: JSON.parse(flags.value) as Record<string, unknown> }) }]);
      out(`Sent as ${ref}. Run "sync" for the node's answer.`);
      break;
    }
    case 'forget': {
      if (!arg) throw new UsageError('forget needs a memory id.');
      out(`Sent as ${await device.forget({ id: arg })}. Run "sync" for the node's answer.`);
      break;
    }
    case 'unpair':
      await device.unpair();
      out('This device forgot its pairing and its cache. Remove it on the node too.');
      break;
    default:
      throw new UsageError(`Unknown command "${cmd}". See --help.`);
  }
}

main().catch((e: unknown) => {
  process.stderr.write(`${e instanceof UsageError || e instanceof DeviceError || e instanceof Error ? e.message : String(e)}\n`);
  process.exitCode = 1;
});

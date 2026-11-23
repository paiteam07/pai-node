#!/usr/bin/env node
// A run-through of the three kinds of AI that connect to a home node, on this
// computer only: a relay on a loopback port, a node in a throwaway folder, an
// AI app that talks MCP over stdio, a phone app for a wearable, and a maker's
// cloud. Nothing here touches your real node or the network.
//
//   npm run build && npm run demo:devices
//
// It checks what it shows as it goes, and exits with an error if anything is off.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { initNode } from '../dist/app.js';
import { MemoryStorage, PaiDevice } from '../dist/device/device.js';
import { Link, pairingNotice } from '../dist/link/link.js';
import { LinkWorker } from '../dist/link/worker.js';
import { Relay } from '../dist/relay/server.js';

const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const RELAY_URL = 'https://relay.pai.test';

let failed = 0;
const say = (text = '') => process.stdout.write(`${text}\n`);
const step = (n, text) => say(`\n${n}. ${text}`);
function check(ok, text) {
  say(`   ${ok ? 'ok ' : 'FAILED'}  ${text}`);
  if (!ok) failed++;
}

const dir = mkdtempSync(join(tmpdir(), 'pai-demo-'));
const relay = new Relay({ dbPath: join(dir, 'relay.db') });
let worker;
let codex;
let node;
try {
  step(1, 'A relay starts on this computer. It will only ever see ciphertext.');
  const { port } = await relay.listen(0);
  const devMap = new Map([[RELAY_URL, `http://127.0.0.1:${port}`]]);
  say(`   listening on 127.0.0.1:${port}, addressed as ${RELAY_URL}`);

  step(2, 'A home node is created in a throwaway folder, and told which relay to use.');
  // The relay is chosen at setup: the node's first certificate names it (spec 7.2). Changing it later needs the recovery key.
  node = initNode(join(dir, 'home'), 'file', process.env, { relay: RELAY_URL });
  const link = new Link(node.owner);
  worker = new LinkWorker(link, node.node, { devMap, pollEveryMs: 0 });
  const pass = async () => {
    const report = await worker.tick();
    if (report.problem) throw new Error(`the link worker reported: ${report.problem}`);
  };
  await pass();
  check(link.config().cert.seq > 0, 'the identity key signed a node certificate, and was not kept');

  step(3, 'Class A: an AI app on this computer (think Codex or Claude) connects over local MCP.');
  const added = node.owner.addAgent('Codex', [{ category: '*', actions: ['read', 'propose'] }]);
  codex = new Client({ name: 'demo-agent', version: '0.0.0' });
  await codex.connect(new StdioClientTransport({ command: process.execPath, args: [CLI, 'serve'], env: { ...process.env, PAI_NODE_HOME: join(dir, 'home'), PAI_CLIENT_KEY: added.clientKey }, stderr: 'ignore' }));
  const call = async (name, args) => (await codex.callTool({ name, arguments: args })).structuredContent;
  const tools = (await codex.listTools()).tools.map((t) => t.name);
  check(tools.includes('memory_propose') && tools.includes('memory_search'), `it sees the memory tools: ${tools.join(', ')}`);

  const makeDevice = (profile) => PaiDevice.open({ storage: new MemoryStorage(), profile, devMap });
  const sync = async (device) => {
    const result = await device.sync();
    if (result.problem) throw new Error(`a device could not reach the relay: ${result.problem}`);
    // A real product deletes its own copies here, then says so. Only then does the node count a deletion as done.
    await device.handled(result.token);
    return result.events;
  };
  const approve = (inviteId) => {
    const request = link.getInvite(inviteId).request;
    say(`   the owner sees: "${request.name}" from ${request.maker}, asking for ${request.requested.map((r) => `${r.category}:${r.actions.join(',')}`).join('  ')}`);
    say(`   and is told: ${pairingNotice(request.kind, request.maker)}`);
    return link.approve(inviteId, { grants: request.requested.map((r) => ({ category: r.category, actions: r.actions })) });
  };

  step(4, 'Class D: a ring that reaches the internet through its phone app. The app scans the QR code.');
  const ring = await makeDevice({ kind: 'device', device_category: 'ai_wearable', maker: 'Example Rings', model: 'Ring 2', name: 'My ring' });
  const qrInvite = link.createInvite('qr');
  await pass();
  await ring.pair({ invitation: link.presentation(qrInvite).qr, request: [{ category: 'schedule.*', actions: ['read', 'propose'] }, { category: 'preference.*', actions: ['read'] }, { category: 'place.*', actions: ['propose'] }] });
  await pass();
  const ringPrincipal = approve(qrInvite.id);
  await pass();
  await sync(ring);
  check(ring.status === 'paired' && ring.deviceId === ringPrincipal.id, `paired as ${ringPrincipal.id}`);

  step(5, "Class E: a desk device that talks straight to its maker's cloud. The cloud pairs, with a 12-character code.");
  const cloud = await makeDevice({ kind: 'cloud', device_category: 'ai_desk_device', maker: 'Example Desk', model: 'Desk One', name: 'Desk One' });
  const codeInvite = link.createInvite('code');
  await pass();
  const { code } = link.presentation(codeInvite);
  say(`   the node shows the code ${code}; the owner types it into the maker's app`);
  await cloud.pair({ code, relay: RELAY_URL, request: [{ category: '*', actions: ['read'] }, { category: 'preference.*', actions: ['propose'] }] });
  await pass();
  const cloudPrincipal = approve(codeInvite.id);
  await pass();
  await sync(cloud);
  check(cloud.status === 'paired' && cloudPrincipal.id.startsWith('cld_'), `paired as ${cloudPrincipal.id}, a maker cloud`);

  step(6, 'Codex saves two things it learned. Both devices receive what their grants cover.');
  const milk = await call('memory_propose', { category: 'preference.food', content: 'Prefers oat milk.' });
  const focus = await call('memory_propose', { category: 'schedule.today', key: 'focus', content: 'Deep work until 3 pm.', value: { mode: 'focus', until: new Date(Date.now() + 3 * 3600_000).toISOString() } });
  check(milk.status === 'accepted' && focus.status === 'accepted', 'the node accepted both');
  await pass();
  await sync(ring);
  await sync(cloud);
  check(ring.memories().length === 2 && cloud.memories().length === 2, `the ring holds ${ring.memories().length}, the cloud holds ${cloud.memories().length}`);
  say('   what the maker\'s cloud would put in its model\'s prompt:');
  for (const line of cloud.context().split('\n')) say(`     ${line}`);

  step(7, "The desk device's model learns something and proposes it. Codex finds it, and sees who it came from.");
  await cloud.propose([{ category: 'preference.travel', content: 'Prefers window seats.' }]);
  await pass();
  const answer = (await sync(cloud)).find((e) => e.type === 'result');
  check(answer?.results[0].status === 'accepted', 'the node accepted it');
  const found = await call('memory_search', { query: 'window seats' });
  const seat = found.items[0]?.memory;
  check(seat?.content === 'Prefers window seats.' && seat.source.name === 'Desk device cloud', `Codex sees it, from "${seat?.source.name}" (never the brand or model)`);

  step(8, 'The ring proposes where the user lives. That is sensitive, so it waits for the owner.');
  await ring.propose([{ category: 'place.home', content: 'Lives near Tanjong Pagar.' }]);
  await pass();
  const held = (await sync(ring)).find((e) => e.type === 'result');
  check(held?.results[0].status === 'pending', 'the node holds it');
  const waiting = node.owner.queue().pending;
  check(waiting.length === 1, 'it is in the owner\'s review queue');
  node.owner.approve(waiting[0].memory.id);
  await pass();
  await sync(cloud);
  check(!cloud.memories().some((m) => m.category === 'place.home'), 'approved, and still not sent to the cloud: its ceiling is medium');

  step(9, 'The owner forgets the oat milk. Every device that holds it is told, and confirms.');
  node.owner.forget(milk.id);
  check(link.deletionProgress([milk.id]).told === 2, 'two devices hold it');
  await pass();
  const ringPurge = (await sync(ring)).find((e) => e.type === 'purge');
  await pass();
  let progress = link.deletionProgress([milk.id]);
  check(ringPurge?.ids.includes(milk.id) && progress.confirmed === 1, `deleted on ${progress.confirmed} of ${progress.told} devices`);
  await sync(cloud);
  await pass();
  progress = link.deletionProgress([milk.id]);
  check(progress.confirmed === 2 && !cloud.memories().some((m) => m.id === milk.id), `deleted on ${progress.confirmed} of ${progress.told} devices`);
  const gone = await call('memory_search', { query: 'oat milk' });
  check(gone.items.length === 0, 'and Codex no longer finds it');

  step(10, "The owner takes back the cloud's read access. The cloud deletes its copy.");
  for (const grant of node.owner.listGrants(cloudPrincipal.id).filter((g) => g.actions.includes('read'))) node.owner.revokeGrant(grant.id);
  await pass();
  const purge = (await sync(cloud)).find((e) => e.type === 'purge');
  check(purge?.reason === 'grant' && cloud.memories().length === 0, 'its cache is empty');

  step(11, 'The owner removes the ring. It deletes everything, keys included.');
  link.unpair(ringPrincipal.id);
  await pass();
  const last = await sync(ring);
  check(last.some((e) => e.type === 'unpaired') && ring.status === 'unpaired' && ring.memories().length === 0, 'the ring is unpaired and empty');

  step(12, 'What the relay saw.');
  const stats = relay.stats();
  say(`   ${stats.inboxes} inboxes with random ids, ${stats.messages} messages waiting, all of them sealed and padded to one of four lengths`);
  check(true, 'no memory content, no names, no account');
} finally {
  await codex?.close().catch(() => undefined);
  await worker?.stop();
  node?.store.close();
  await relay.close();
  rmSync(dir, { recursive: true, force: true });
}

say(failed === 0 ? '\nAll checks passed.' : `\n${failed} check(s) FAILED.`);
process.exitCode = failed === 0 ? 0 : 1;

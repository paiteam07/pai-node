// The desktop app, started for real with its window hidden (see PAI_DESKTOP_SELFTEST in main.mjs).
// Needs the node built one folder up: run "npm run build" there first.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { initNode, launchConfig, openNode } from '../../dist/app.js';

const electron = createRequire(import.meta.url)('electron');
const desktop = fileURLToPath(new URL('..', import.meta.url));
/** PAI_DESKTOP_APP runs the tests against a packaged app's binary instead of the sources. */
const packaged = process.env.PAI_DESKTOP_APP;

function runApp(home, { ms = 1500, during } = {}) {
  const out = mkdtempSync(join(tmpdir(), 'pai-desktop-'));
  const child = spawn(packaged ?? electron, packaged ? [] : [desktop], { env: { PATH: process.env.PATH, HOME: process.env.HOME, PAI_NODE_HOME: home, PAI_DESKTOP_SELFTEST: out, PAI_DESKTOP_SELFTEST_MS: String(ms) }, stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (c) => { stderr += c; });
  return new Promise((resolve, reject) => {
    const started = setInterval(() => {
      if (!existsSync(join(out, 'started'))) return;
      clearInterval(started);
      during?.();
    }, 50);
    child.on('exit', (code) => {
      clearInterval(started);
      if (code !== 0 || !existsSync(join(out, 'result.json'))) return reject(new Error(`the app exited with ${code}: ${stderr}`));
      resolve({ result: JSON.parse(readFileSync(join(out, 'result.json'), 'utf8')), png: readFileSync(join(out, 'window.png')) });
    });
  });
}

const tempHome = () => join(mkdtempSync(join(tmpdir(), 'pai-desktop-home-')), 'home');

describe('the desktop app', () => {
  it('opens the setup screen on a computer without a node, in a page without Node access', async () => {
    const home = tempHome();
    const { result, png } = await runApp(home);
    assert.deepEqual([result.state, result.home, result.tray], ['setup', home, true]);
    assert.equal(result.page.title, 'PAI Home Node');
    assert.ok(result.page.heading, 'the setup screen has a heading');
    assert.equal(result.page.node, 'undefined', 'the page has no Node globals');
    assert.equal(result.page.tokenInAddress, false, 'the token left the address');
    assert.match(result.origin, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.deepEqual([...png.subarray(1, 4)].map((b) => String.fromCharCode(b)).join(''), 'PNG');
    assert.ok(png.length > 10_000, 'the window drew something');
  });

  it('gives assistants a launch configuration that runs the node with the app itself', async () => {
    const home = tempHome();
    const { result } = await runApp(home);
    const { command, args, env } = result.command;
    assert.equal(command, packaged ?? electron);
    assert.deepEqual([args.length, args[1], env], [2, 'serve', { ELECTRON_RUN_AS_NODE: '1' }]);
    assert.ok(existsSync(args[0]), 'the node\'s command line is a real file, not inside an archive');
    assert.deepEqual(launchConfig(home, 'paik_x', result.command).mcpServers.pai.env, { ELECTRON_RUN_AS_NODE: '1', PAI_CLIENT_KEY: 'paik_x', PAI_NODE_HOME: home });

    // That command really is a working MCP server: create a node, then talk to it as a client would.
    const n = initNode(home, 'file', {});
    const agent = n.owner.addAgent('Desk assistant', [{ category: 'preference.*', actions: ['read', 'propose'] }]);
    n.store.close();
    const child = spawn(command, args, { env: { ...env, PATH: process.env.PATH, PAI_NODE_HOME: home, PAI_CLIENT_KEY: agent.clientKey }, stdio: ['pipe', 'pipe', 'ignore'] });
    try {
      let buffer = '';
      const answers = new Map();
      child.stdout.on('data', (chunk) => {
        buffer += chunk;
        for (let nl = buffer.indexOf('\n'); nl >= 0; nl = buffer.indexOf('\n')) {
          const line = buffer.slice(0, nl);
          buffer = buffer.slice(nl + 1);
          if (line.trim()) { const m = JSON.parse(line); answers.get(m.id)?.(m); }
        }
      });
      let id = 0;
      const request = (method, params) => new Promise((resolve, reject) => {
        id += 1;
        answers.set(id, resolve);
        child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
        setTimeout(() => reject(new Error(`no answer to ${method}`)), 15_000).unref();
      });
      const init = await request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } });
      assert.equal(init.result.serverInfo.name, 'pai-node');
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
      const saved = await request('tools/call', { name: 'memory_propose', arguments: { category: 'preference.food', content: 'The user likes tea.' } });
      assert.equal(saved.result.structuredContent.status, 'accepted');
    } finally {
      child.kill();
    }
  });

  it('notices what starts to wait for the owner while it runs', async () => {
    const home = tempHome();
    const n = initNode(home, 'file', {});
    const agent = n.owner.addAgent('Desk assistant', [{ category: 'preference.*', actions: ['read', 'propose'] }]);
    n.node.callTool(n.node.authenticate(agent.clientKey), 'memory_propose', { category: 'preference.food', content: 'The user has type 2 diabetes and avoids sugar.' });
    n.store.close();
    // One item waits before the app starts: it is counted, but it is not news.
    const before = await runApp(home);
    assert.deepEqual([before.result.state, before.result.waiting, before.result.notified], ['ready', 1, 0]);

    // Another arrives while the app runs, from an assistant's own process.
    const { result } = await runApp(home, {
      ms: 4000,
      during: () => setTimeout(() => {
        const peer = openNode(home, {});
        peer.node.callTool(peer.node.authenticate(agent.clientKey), 'memory_propose', { category: 'preference.work', content: 'The user earns 120,000 dollars a year.' });
        peer.store.close();
      }, 1200),
    });
    assert.deepEqual([result.waiting, result.notified], [2, 1]);
    if (process.platform === 'darwin') assert.equal(result.trayTitle.trim(), '2', 'the menu bar item shows the count');
  });
});

#!/usr/bin/env node
// pai-node: the home node's own interface for the owner, and the MCP server entry point.
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { initNode, launchConfig, type OpenNode, openNode, restoreNode, type ServerCommand } from './app.ts';
import { BackupError } from './backup.ts';
import { CertificateError } from './certificate.ts';
import { planRestore, type RestoreChoices, type RestorePlan } from './restore.ts';
import { RecoveryKeyError } from './identity.ts';
import { ToolError } from './errors.ts';
import { defaultKeyStore, type KeyStoreKind, NodeLockedError, NotInitializedError, readConfig, resolveHome } from './keystore.ts';
import type { Action, Grant, Memory } from './model.ts';
import type { ProposalInput } from './node.ts';
import { BRIDGE_WARNING, EXPORT_WARNING, GRANT_NOTICE, type GrantInput, MOVED_NOTICE, OwnerError, PRESETS, RECOVERY_NOTICE } from './owner.ts';
import { protocolSource } from './protocol.ts';
import { NODE_VERSION, serve } from './server.ts';
import { cleanLabel, cleanText, type Invite, Link, LinkError, pairingNotice, quoted, requestedGrants } from './link/link.ts';
import { LinkWorker } from './link/worker.ts';
import { startUi } from './ui.ts';
import { genericName } from './wire/types.ts';
import { type AutoAccept, isRestrictedCategory, parseFilter, type Sensitivity } from './taxonomy.ts';

const HELP = `pai-node ${NODE_VERSION} — a PAI home node (PAI Protocol 0.1, local MCP)

Usage: pai-node [--home DIR] <command>

Setup
  init [--key-store keychain|file|passphrase] [--backup-dir DIR] [--relay URL]
                                                Create the node (default home: ~/.pai-node, or $PAI_NODE_HOME),
                                                issue its first certificate, and show your recovery key, once
  status                                        Show the node, its agents and its queues
  ui [--port N] [--no-open]                     Open the node's interface in your browser (this computer only)
  serve                                         Run the MCP server over stdio (reads PAI_CLIENT_KEY)

Agents and grants
  agent add --name NAME [--preset general|work] [--grant SPEC]... [--yes]
  agent list
  agent rename <agent> <name>
  agent always-ask <agent> on|off               Make every proposal from this agent wait for you
  agent confirm-in-chat <agent> on|off          Let the node ask you inside the conversation (default on)
  agent rotate-key <agent>                      Issue a new client key; the old one stops working
  agent revoke-key <agent>                      Stop the agent's key from working
  agent remove <agent>                          Remove the agent, its key and its grants
  grant add <agent> --category FILTER --actions read,propose,forget
            [--max-sensitivity LEVEL] [--auto-accept none|LEVEL] [--expires RFC3339] [--yes]
  grant list [<agent>]
  grant revoke <grant-id>
  SPEC is category:actions[:max-sensitivity[:auto-accept]], for example "work.*:read,propose".

Queues
  queue list                                    Proposals waiting for you, the quarantine, and forget requests
  queue approve <mem-id> [--category CATEGORY]  Accept a pending proposal (optionally under another category)
  queue reject <mem-id>                         Delete a pending proposal
  queue release <mem-id>                        Accept a quarantined item
  queue discard <mem-id>                        Delete a quarantined item
  queue forget-approve <request-id>             Forget the memory an agent asked to forget
  queue forget-reject <request-id>              Keep it

Memories
  memory list [--category FILTER] [--status accepted,pending,quarantined,superseded]
  memory show <mem-id|category#key>
  memory history <mem-id|category#key>
  memory add --category C --content TEXT [--key K] [--value JSON] [--lang TAG] [--valid-until T] [--force]
  memory confirm <mem-id>
  memory forget <mem-id|category#key> [--yes]
  memory derived                                Memories derived from one you have forgotten

Export and import
  export --out DIR [--history] [--passphrase-env VAR] [--yes]
  import <file> [--trusted] [--passphrase-env VAR]
  bridge export [--categories FILTER,...] [--out FILE] [--yes]

Recovery key and backups
  backup set-folder <dir>                       Pick the folder for encrypted backups (one a day, and within
                                                minutes of a forget, a grant change or a device change)
  backup now [--out DIR]                        Write a backup now
  backup list                                   Show the backups in your folder
  recovery verify [--recovery-key-env VAR]      Check that the recovery key you wrote down is right
  recovery setup [--relay URL]                  Create a recovery key for a node that has none
  node rotate-keys [--recovery-key-env VAR]     Replace this node's own keys (needs your recovery key)
  restore <backup-folder|backup-file> [--key-store KIND] [--recovery-key-env VAR]
          [--backup FILE] [--exclude FILE]... [--stolen] [--keep ID]... [--remove-device ID]...
          [--accept-unreadable] [--backup-dir DIR] [--yes]
                                                Restore into a new home (--home), with your recovery key.
                                                The plan is shown first: which backup, what newer backups make
                                                it forget or remove, and which devices are reconnected.
                                                --backup picks another backup than the newest; --exclude leaves
                                                one out altogether; --stolen says the old computer was stolen;
                                                --keep leaves out a removal only the stolen node's backups record;
                                                --remove-device does not reconnect a device (it is told to unpair).

Devices (AI hardware and maker clouds, through a relay)
  relay set <https-url> [--recovery-key-env VAR]
                                                Choose the relay devices reach this node through. Another relay
                                                than the current one needs your recovery key
  relay show
  run                                           Keep devices in sync without the interface (Ctrl-C to stop)
  device invite [--code] [--no-wait]            Show a pairing code for a device (QR text, or 12 characters with --code)
  device requests                               Pairing requests waiting for your answer
  device approve <invite-id> [--name NAME] [--grant SPEC]... [--yes]
                                                Pair the device. Without --grant it gets what it asked for.
                                                With --grant you can only narrow: no other category or action,
                                                and no higher sensitivity ceiling than it asked for
  device decline <invite-id>
  device list                                   Paired devices, and removed ones with whether they confirmed
  device remove <device-id> [--yes]             Unpair: its grants end at once, and it is told to delete
                                                everything it cached

Housekeeping
  audit [--limit N] [--agent <agent>]
  sweep                                         Delete expired waiting items and long-expired memories
`;

class UsageError extends Error {}

/**
 * How often a process that keeps the node open looks for due backups and for a node that replaced
 * it. Once a minute keeps a backup well within the 10 minutes of spec 10.3. PAI_HOUSEKEEPING_MS
 * can only make it more frequent (tests do), never less.
 */
const HOUSEKEEPING_MS = Math.min(60_000, Math.max(100, Number(process.env.PAI_HOUSEKEEPING_MS) || 60_000));

/** How often a server started by an AI client passes on what is waiting for devices. PAI_LINK_MS can only make it more frequent (tests do). */
const SERVE_LINK_MS = Math.min(5_000, Math.max(100, Number(process.env.PAI_LINK_MS) || 5_000));

const { values: flags, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    home: { type: 'string' },
    help: { type: 'boolean', short: 'h' },
    version: { type: 'boolean' },
    yes: { type: 'boolean', short: 'y' },
    json: { type: 'boolean' },
    'key-store': { type: 'string' },
    name: { type: 'string' },
    preset: { type: 'string' },
    grant: { type: 'string', multiple: true },
    category: { type: 'string' },
    categories: { type: 'string' },
    actions: { type: 'string' },
    'max-sensitivity': { type: 'string' },
    'auto-accept': { type: 'string' },
    expires: { type: 'string' },
    status: { type: 'string' },
    content: { type: 'string' },
    key: { type: 'string' },
    value: { type: 'string' },
    lang: { type: 'string' },
    'valid-until': { type: 'string' },
    force: { type: 'boolean' },
    out: { type: 'string' },
    history: { type: 'boolean' },
    'passphrase-env': { type: 'string' },
    trusted: { type: 'boolean' },
    limit: { type: 'string' },
    agent: { type: 'string' },
    'backup-dir': { type: 'string' },
    'recovery-key-env': { type: 'string' },
    port: { type: 'string' },
    'no-open': { type: 'boolean' },
    code: { type: 'boolean' },
    'no-wait': { type: 'boolean' },
    relay: { type: 'string' },
    backup: { type: 'string' },
    exclude: { type: 'string', multiple: true },
    stolen: { type: 'boolean' },
    keep: { type: 'string', multiple: true },
    'remove-device': { type: 'string', multiple: true },
    'accept-unreadable': { type: 'boolean' },
  },
});

const home = resolveHome(flags.home);
const out = (text = ''): void => { process.stdout.write(text + '\n'); };
const err = (text: string): void => { process.stderr.write(text + '\n'); };

async function confirm(question: string): Promise<void> {
  if (flags.yes) return;
  if (!process.stdin.isTTY) throw new UsageError(`${question}\nThis needs your confirmation. Run it in a terminal, or pass --yes.`);
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  const answer = (await rl.question(`${question} [y/N] `)).trim().toLowerCase();
  rl.close();
  if (answer !== 'y' && answer !== 'yes') throw new UsageError('Cancelled.');
}

/** A yes/no question at the terminal, with a default for an empty answer. Only called when there is a terminal. */
async function ask(question: string, byDefault: boolean): Promise<boolean> {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  const answer = (await rl.question(`${question} ${byDefault ? '[Y/n]' : '[y/N]'} `)).trim().toLowerCase();
  rl.close();
  return answer === '' ? byDefault : answer === 'y' || answer === 'yes';
}

/** What a restore would do, for the owner to read before it happens (spec 10.3). */
function showRestorePlan(plan: RestorePlan): void {
  const tell = err;
  tell(`Backups of ${plan.user_id} in ${plan.folder}:`);
  for (const b of plan.backups) {
    const notes = [b.role === 'chosen' ? 'TO BE RESTORED' : b.role === 'newer' ? 'newer: carried over' : b.role === 'excluded' ? 'excluded' : 'older: not used', b.under_stolen_certificate ? 'under the stolen certificate' : '', b.readable === false ? 'CANNOT BE READ' : ''].filter(Boolean);
    tell(`  ${b.created_at}  certificate ${b.seq}  ${b.path}  (${notes.join('; ')})`);
  }
  for (const i of plan.ignored) tell(`  ignored: ${i.path} (${i.reason === 'old_format' ? 'written in the old backup format, which is no longer read' : 'its certificate number is not signed by your identity'})`);
  tell(`Restoring the backup of ${plan.chosen.created_at}.`);
  if (plan.newest.path !== plan.chosen.path) tell(`It is not the newest. The newest is of ${plan.newest.created_at}.`);
  tell(`Anything you changed after ${plan.newest.created_at} is not in any backup. If you forgot something after that, forget it again afterwards.`);
  if (plan.stolen) {
    tell(`You said the old node was stolen. Backups under certificate ${plan.stolen.seq} may have been written by whoever has it.`);
    if (!plan.stolen.earlier_certificate) tell('There is no backup under an earlier certificate to compare with: check the devices below yourself.');
  }
  for (const u of plan.unreadable) tell(`! A newer backup cannot be read: ${u.path} (${u.problem}) What it records will NOT be carried over.`);
  if (plan.carry_over.length > 0) tell('Carried over from newer backups (a restore never brings back what was forgotten or removed later):');
  for (const c of plan.carry_over) {
    const what = c.action === 'forget' ? 'forget memory' : c.action === 'delete' ? 'delete waiting proposal' : c.action === 'remove' ? `remove ${c.kind}` : c.action === 'narrow' ? 'narrow grant' : c.action === 'unpair' ? 'unpair' : 'stricter settings for';
    tell(`  ${c.kept ? '(left out) ' : ''}${what} ${c.id}  ${c.label}${c.detail ? `: ${cleanText(c.detail, 200)}` : ''}${c.optional ? '  [only the stolen node\'s backups record this; leave it out with --keep ' + c.id + ']' : ''}`);
  }
  const device = (d: { id: string; name: string; maker: string; model: string }): string => `${d.id}  ${cleanLabel(d.name)} — ${cleanLabel(d.maker)} ${cleanLabel(d.model)}`;
  if (plan.devices.reconnect.length > 0) tell('Devices that will be reconnected (each gets this node\'s new certificate and a fresh copy of what it may read):');
  for (const d of plan.devices.reconnect) tell(`  ${device(d)}; paired ${d.paired_at}; last heard from ${d.last_heard_at ?? 'unknown'}  [do not reconnect: --remove-device ${d.id}]`);
  if (plan.devices.unpair.length > 0) tell('Devices that will be told to unpair and delete what they hold:');
  for (const d of plan.devices.unpair) tell(`  ${device(d)} (${d.reason === 'removed_by_owner' ? 'removed by you' : d.reason === 'unpaired_before' ? 'was being unpaired' : 'removed after this backup'})`);
  if (plan.devices.pair_again.length > 0) tell('Devices paired after this backup. They are not restored; pair them again:');
  for (const d of plan.devices.pair_again) tell(`  ${device(d)}`);
  for (const f of plan.devices.flagged) tell(`! ${f.id}  ${cleanLabel(f.name)}: ${f.reason}`);
  tell(`The restored node will hold ${plan.counts.memories} memory records, ${plan.counts.tombstones} tombstones, ${plan.counts.agents} agents, ${plan.counts.devices} devices and ${plan.counts.grants} grants.`);
}

/** The recovery key, from the named environment variable or typed at the terminal. Never from an argument. */
async function askRecoveryKey(): Promise<string> {
  const envName = flags['recovery-key-env'];
  if (envName) {
    const value = process.env[envName];
    if (!value) throw new UsageError(`The environment variable ${envName} is empty.`);
    return value;
  }
  if (!process.stdin.isTTY) throw new UsageError('Type the recovery key in a terminal, or pass --recovery-key-env VAR.');
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  const answer = await rl.question('Recovery key (32 characters): ');
  rl.close();
  return answer;
}

function showRecoveryKey(recoveryKey: string): void {
  out();
  out('Your recovery key:');
  out();
  out(`    ${recoveryKey}`);
  out();
  out(RECOVERY_NOTICE);
  out();
}

function keyStoreFlag(): KeyStoreKind {
  const kind = (flags['key-store'] ?? defaultKeyStore()) as KeyStoreKind;
  if (!['keychain', 'file', 'passphrase'].includes(kind)) throw new UsageError('--key-store must be keychain, file or passphrase.');
  return kind;
}

function need(value: string | undefined, what: string): string {
  if (value === undefined || value === '') throw new UsageError(`Missing ${what}. See "pai-node --help".`);
  return value;
}

function parseGrantSpec(spec: string): GrantInput {
  const [category, actions, max, auto] = spec.split(':');
  if (!category || !actions) throw new UsageError(`Bad grant "${spec}". Use category:actions[:max-sensitivity[:auto-accept]].`);
  return {
    category,
    actions: actions.split(',') as Action[],
    ...(max && { max_sensitivity: max as Sensitivity }),
    ...(auto && { auto_accept_up_to: auto as AutoAccept }),
  };
}

function describeGrant(g: GrantInput | Grant): string {
  const id = 'id' in g ? `${g.id}  ` : '';
  const expires = g.expires_at ? `, until ${g.expires_at}` : '';
  return `${id}${g.category}  ${g.actions.join(',')}  (reads up to ${g.max_sensitivity ?? 'medium'}, auto-accepts up to ${g.auto_accept_up_to ?? 'medium'}${expires})`;
}

function grantWarnings(g: GrantInput): string[] {
  const warnings: string[] = [];
  const f = parseFilter(g.category);
  if (f.kind !== 'all' && isRestrictedCategory(f.path)) {
    warnings.push(`"${g.category}" is a restricted category (health, finance, identity).`);
    if (g.actions.includes('read') && (g.max_sensitivity ?? 'medium') !== 'restricted') warnings.push('Its memories can only be read with --max-sensitivity restricted.');
  }
  return warnings;
}

function describeMemory(m: Memory, extra: string[] = []): string {
  const slot = m.key !== undefined ? `#${m.key}` : '';
  const facts = [m.status, m.sensitivity, `v${m.version}`, m.confirmed ? 'confirmed' : undefined, `from ${m.source.name}`, m.valid_until ? `valid until ${m.valid_until}` : undefined, ...extra].filter(Boolean);
  return `${m.id}  ${m.category}${slot}\n    ${m.content}\n    ${facts.join(' · ')}`;
}

function serverCommand(): ServerCommand {
  const self = fileURLToPath(import.meta.url);
  // Inside the desktop app the runtime is the app's own binary, which acts as Node only when told to.
  return { command: process.execPath, args: [self, 'serve'], ...(process.versions.electron && { env: { ELECTRON_RUN_AS_NODE: '1' } }) };
}

function printKey(n: OpenNode, name: string, clientKey: string): void {
  out('Client key (shown once; the node keeps only a hash of it):');
  out(`  ${clientKey}`);
  out();
  out('MCP launch configuration for this agent:');
  out(JSON.stringify(launchConfig(n.home, clientKey, serverCommand()), null, 2));
  out();
  out(`Keep the key out of shared files. To replace it: pai-node agent rotate-key "${name}"`);
}

/**
 * Opens the interface in the owner's browser. The address holds the session key, and a process's
 * arguments are visible to other users of the machine, so the browser is given a file only the
 * owner can read, which forwards to the address. The file is removed a moment later.
 */
function openInBrowser(url: string): void {
  try {
    const dir = mkdtempSync(join(tmpdir(), 'pai-node-ui-'));
    const file = join(dir, 'open.html');
    const target = url.replace(/&/g, '&amp;').replace(/"/g, '&quot;');
    writeFileSync(file, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=${target}"><title>PAI</title>`, { mode: 0o600 });
    const [command, args] = process.platform === 'darwin' ? ['open', [file]] : process.platform === 'win32' ? ['cmd', ['/c', 'start', '', file]] : ['xdg-open', [file]];
    const child = spawn(command, args, { stdio: 'ignore', detached: true });
    child.on('error', () => err('pai-node: could not open a browser. Open the address above yourself.'));
    child.unref();
    const remove = (): void => rmSync(dir, { recursive: true, force: true });
    setTimeout(remove, 15_000).unref();
    process.on('exit', remove);
  } catch {
    err('pai-node: could not open a browser. Open the address above yourself.');
  }
}

async function main(): Promise<void> {
  const [cmd, sub, ...rest] = positionals;
  if (flags.version) return out(NODE_VERSION);
  if (flags.help || !cmd || cmd === 'help') return out(HELP);

  if (cmd === 'init') {
    const kind = keyStoreFlag();
    const n = initNode(home, kind, process.env, { relay: flags.relay });
    n.node.audit('user', 'owner.init', [], 'ok', { key_store: kind });
    const backupDir = flags['backup-dir'] ? n.owner.setBackupDir(flags['backup-dir']) : undefined;
    const relay = n.owner.certificate()!.relay;
    // The first certificate was just issued: it goes into the first backup at once (spec 10.3).
    if (backupDir) {
      try { n.owner.backupIfDue(); } catch (e) { err(`pai-node: the first backup could not be written: ${e instanceof Error ? e.message : 'unexpected error'}`); }
    }
    n.store.close();
    out(`Created a PAI node in ${home}`);
    out(`Database key: ${kind === 'keychain' ? 'macOS keychain' : kind === 'file' ? join(home, 'node.key') + ' (readable only by you)' : 'wrapped under your passphrase'}`);
    showRecoveryKey(n.recoveryKey);
    out(backupDir ? `Encrypted backups go to ${backupDir}: one a day, and one within minutes of anything a restore must not lose.` : 'No backup folder is set yet. Pick one, ideally on another disk or in a synced folder: pai-node backup set-folder DIR');
    out(`Devices will reach this node through ${relay}. To use another relay: pai-node relay set https://...`);
    out('Next: pai-node agent add --name "My assistant" --preset general');
    return;
  }

  if (cmd === 'restore') {
    const source = resolve(need(sub, 'the backup folder or file'));
    if (!existsSync(source)) throw new UsageError(`No such file or folder: ${source}`);
    const kind = keyStoreFlag();
    const recoveryKey = await askRecoveryKey();
    const choices: RestoreChoices = {
      ...(flags.backup !== undefined && { backup: resolve(flags.backup) }),
      exclude: (flags.exclude ?? []).map((path) => resolve(path)),
      stolen: flags.stolen === true,
      keep: [...(flags.keep ?? [])],
      removeDevices: [...(flags['remove-device'] ?? [])],
    };
    let plan = planRestore(source, recoveryKey, choices);
    const interactive = !flags.yes && process.stdin.isTTY === true;
    if (interactive) {
      // Whatever only the stolen node's backups would remove, and every device about to be reconnected, is the owner's call.
      for (const c of plan.carry_over.filter((x) => x.optional && !x.kept)) {
        if (!(await ask(`Only backups under the stolen certificate record this: ${c.action} ${c.label}${c.detail ? ` ("${cleanText(c.detail, 120)}")` : ''}. Carry it over?`, true))) choices.keep!.push(c.id);
      }
      // What was left out can bring a device back: the devices are asked about as the plan stands now.
      plan = planRestore(source, recoveryKey, choices);
      for (const d of plan.devices.reconnect) {
        if (!(await ask(`Reconnect ${cleanLabel(d.name)} (${cleanLabel(d.maker)} ${cleanLabel(d.model)}; paired ${d.paired_at}; last heard from ${d.last_heard_at ?? 'unknown'})?`, true))) choices.removeDevices!.push(d.id);
      }
      plan = planRestore(source, recoveryKey, choices);
    }
    showRestorePlan(plan);
    let acceptUnreadable = flags['accept-unreadable'] === true;
    if (plan.unreadable.length > 0 && !acceptUnreadable) {
      if (!interactive) throw new UsageError('A newer backup cannot be read, so what it records would not be carried over. Wait until it is complete, leave it out with --exclude FILE, or confirm with --accept-unreadable.');
      acceptUnreadable = await ask('A newer backup cannot be read. Something you forgot or removed since could come back. Restore anyway?', false);
      if (!acceptUnreadable) throw new UsageError('Cancelled.');
    }
    await confirm(`Restore the backup of ${plan.chosen.created_at} into ${home}?`);
    const r = restoreNode(home, kind, source, recoveryKey, { ...choices, approved: plan.token, acceptUnreadable, ...(flags['backup-dir'] !== undefined && { backupDir: flags['backup-dir'] }) });
    const agents = r.owner.listAgents();
    const backupDir = r.owner.backupDir();
    r.store.close();
    out(`Restored the backup of ${r.header.created_at} into ${home}`);
    out(`${r.summary.memories} memories (all versions and waiting items), ${r.summary.tombstones} tombstones, ${r.summary.grants} grants, ${r.summary.audit} audit entries.`);
    if (agents.length > 0) {
      out(`${agents.length} agent(s) came back with their grants but without a client key. Give each a new key:`);
      for (const a of agents) out(`  pai-node agent rotate-key "${a.name}"`);
    }
    out(`This node has a new certificate (${r.link.cert_seq}). The old node, if it still runs, can no longer reach your devices.`);
    if (r.link.reconnected > 0) out(`${r.link.reconnected} paired device(s) restored. They stay paired: each is told about this node the next time the PAI app or "pai-node run" is running.`);
    if (r.link.unpaired > 0) out(`${r.link.unpaired} device(s) will be told to unpair.`);
    if (r.plan.devices.pair_again.length > 0) out(`${r.plan.devices.pair_again.length} device(s) were paired after this backup: pair them again with "pai-node device invite".`);
    out(backupDir
      ? `Your recovery key stays the same. Backups of this node go to ${backupDir}.`
      : 'Your recovery key stays the same. Pick a backup folder for this node: pai-node backup set-folder DIR');
    if (!backupDir) out('Use the folder your old node used, if it may still be running: it stops by itself when it sees this node\'s first backup there.');
    return;
  }

  if (cmd === 'serve') {
    if (!readConfig(home)) throw new NotInitializedError(home);
    let opened: OpenNode | undefined;
    // Housekeeping when the server opens the node, and every minute while it runs: whether another node
    // has replaced this one, the daily sweep, the daily backup, and any backup that a change made due
    // (spec 10.3: within 10 minutes), whichever process made that change.
    let told = false;
    const daily = (): void => {
      if (!opened) return;
      try {
        opened.owner.housekeeping();
      } catch (e) {
        err(`pai-node: a backup or housekeeping failed: ${e instanceof OwnerError || e instanceof BackupError ? e.message : 'unexpected error'}`);
      }
      // Said once, when the node opens stopped or stops while this server runs. Agents get it with every call.
      if (!told && opened.owner.replaced()) {
        told = true;
        err(`pai-node: ${MOVED_NOTICE}`);
      }
    };
    setInterval(daily, HOUSEKEEPING_MS).unref();
    // A node sends tombstones, grant changes and checkpoints whenever it runs, including when it runs only
    // to serve an agent (spec 3.5, step 4). So this process runs the link worker too. If the PAI app or
    // "pai-node run" is open, that one holds the link and this worker stays idle. It only polls: an open
    // listen stream would keep this process alive after the client has closed the connection.
    let worker: LinkWorker | undefined;
    const startWorker = (n: OpenNode): void => {
      const link = new Link(n.owner);
      if (worker || !link.config()) return;
      worker = new LinkWorker(link, n.node, { log: (line) => err(`pai-node: ${line}`) });
      worker.start(SERVE_LINK_MS, { listen: false });
    };
    // When the server ends (the client closed the connection, or stopped the process), whatever it
    // changed that a restore must not lose goes into a backup first, as after every other command
    // (spec 10.3). The next housekeeping would be up to a minute away, and this process will not see it.
    const backupBeforeEnding = (): void => {
      if (!opened) return;
      try {
        opened.owner.backupIfDue();
      } catch (e) {
        err(`pai-node: the backup could not be written (${e instanceof Error ? e.message : 'unexpected error'}). It will be tried again.`);
      }
    };
    let ending = false;
    const end = (exit: boolean): void => {
      if (ending) return;
      ending = true;
      // At once, before anything is waited for: a process that is being stopped may not get much longer.
      backupBeforeEnding();
      void (worker?.stop() ?? Promise.resolve()).catch(() => undefined).then(() => {
        // The worker's last pass may have brought a change of its own.
        backupBeforeEnding();
        if (exit) process.exit(0);
      });
    };
    process.stdin.once('close', () => end(false));
    process.once('SIGTERM', () => end(true));
    process.once('SIGINT', () => end(true));
    serve({
      // Opened lazily and retried while locked, so the owner can unlock a running node.
      getNode: () => {
        if (!opened) {
          opened = openNode(home);
          daily();
          startWorker(opened);
        }
        return opened.node;
      },
      clientKey: process.env.PAI_CLIENT_KEY,
      log: (line) => err(`pai-node: ${line}`),
    });
    err(`pai-node ${NODE_VERSION}: serving MCP over stdio (home ${home})`);
    return;
  }

  if (cmd === 'ui') {
    let port: number | undefined;
    if (flags.port !== undefined) {
      port = Number(flags.port);
      if (!Number.isInteger(port) || port < 0 || port > 65535) throw new UsageError('--port must be a port number.');
    }
    const ui = await startUi({ home, port, serverCommand: serverCommand(), version: NODE_VERSION, log: (line) => err(`pai-node: ${line}`) });
    out(`pai-node ${NODE_VERSION}: the interface is at`);
    out();
    out(`    ${ui.url}`);
    out();
    out('Only this computer can reach it, and only with this address: it holds a key that changes every time.');
    out('Press Ctrl-C to stop.');
    if (!flags['no-open']) openInBrowser(ui.url);
    const stop = (): void => { void ui.close().then(() => process.exit(0)); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
    return;
  }

  if (cmd === 'run') {
    const n = openNode(home);
    const link = new Link(n.owner);
    if (!link.config()) {
      n.store.close();
      throw new UsageError('This node has no identity yet. Run "pai-node recovery setup".');
    }
    const worker = new LinkWorker(link, n.node, { log: (line) => err(`pai-node: ${line}`) });
    let told = false;
    const daily = (): void => {
      try {
        n.owner.housekeeping();
      } catch (e) {
        err(`pai-node: a backup or housekeeping failed: ${e instanceof OwnerError || e instanceof BackupError ? e.message : 'unexpected error'}`);
      }
      if (!told && n.owner.replaced()) {
        told = true;
        err(MOVED_NOTICE);
      }
    };
    daily();
    setInterval(daily, HOUSEKEEPING_MS).unref();
    worker.start();
    out(`pai-node ${NODE_VERSION}: keeping ${n.owner.listDevices().length} device(s) in sync through ${link.config()!.relay}`);
    out('Press Ctrl-C to stop.');
    const stop = (): void => { void worker.stop().then(() => { n.store.close(); process.exit(0); }); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
    // Keeps the process alive: the worker's own timers do not.
    setInterval(() => undefined, 60_000);
    return;
  }

  const n = openNode(home);
  const { owner } = n;
  const link = new Link(owner);
  // A node that has been replaced tells its owner with every command (spec 10.3).
  if (owner.replaced()) err(MOVED_NOTICE);
  /** Commands that reach devices do nothing on a node that has been replaced. */
  const notMoved = (): void => {
    if (owner.replaced()) throw new UsageError('This node has stopped, so it does not talk to devices any more.');
  };
  /** Sends what is waiting for devices. If the PAI app is running it holds the link and sends it itself. */
  const sendToDevices = async (): Promise<void> => {
    if (!link.config() || owner.replaced()) return;
    const worker = new LinkWorker(link, n.node);
    try {
      for (let i = 0; i < 5; i++) {
        const report = await worker.tick();
        if (!report.active) return out('The PAI app is running and will pass this on within a few seconds.');
        if (report.problem) return out(`The relay could not be reached (${report.problem}). It will be sent the next time the PAI app or "pai-node run" is running.`);
        if (link.outbox(1).length === 0) return;
      }
    } finally {
      await worker.stop();
    }
  };
  const describeRequest = (invite: Invite): void => {
    const r = invite.request!;
    // What the device says about itself is shown as quoted values (spec 7.4, step 4): it must not read as the node's own words.
    out(`  ${invite.id}  name ${quoted(r.name)} — ${genericName(r.kind, r.device_category)}, maker ${quoted(r.maker)}, model ${quoted(r.model)}`);
    // Each entry with the ceiling it asks for: the highest sensitivity it wants to read or forget (medium unless it names one).
    out(r.requested.length === 0 ? '    asks for nothing' : `    asks for: ${r.requested.map((g) => `${g.category}:${g.actions.join(',')} (up to ${g.max_sensitivity ?? 'medium'})`).join('  ')}`);
    out(`    ${pairingNotice(r.kind, r.maker)}`);
  };
  try {
    switch (`${cmd} ${sub ?? ''}`.trim()) {
      case 'relay set': {
        notMoved();
        const url = need(rest[0], 'the relay address');
        const current = link.config();
        let config;
        try {
          // Naming the relay the node already uses changes nothing and needs no key.
          config = link.enable(url);
        } catch (e) {
          if (!(e instanceof LinkError) || !/recovery key/.test(e.message) || !current) throw e;
          err(`This node uses ${current.relay}. Another relay needs a new node certificate, which only your recovery key can sign.`);
          config = link.enable(url, { recoveryKey: await askRecoveryKey() });
        }
        out(`Devices reach this node through ${config.relay}`);
        out('Add one with: pai-node device invite');
        break;
      }

      case 'relay show': {
        const config = link.config();
        out(config ? `${config.relay} (node certificate ${config.cert.seq})` : 'This node has no identity yet. Run "pai-node recovery setup".');
        break;
      }

      case 'node rotate-keys': {
        notMoved();
        err('This replaces the node\'s own signing and encryption keys and its inbox. Every paired device is sent the new certificate and a fresh copy of what it may read.');
        const recoveryKey = await askRecoveryKey();
        await confirm('Replace this node\'s keys?');
        const config = link.rotateNodeKeys(recoveryKey);
        out(`This node has new keys (node certificate ${config.cert.seq}).`);
        await sendToDevices();
        break;
      }

      case 'device invite': {
        notMoved();
        if (!link.config()) throw new UsageError('This node has no identity yet. Run "pai-node recovery setup".');
        const invite = link.createInvite(flags.code ? 'code' : 'qr');
        const worker = new LinkWorker(link, n.node);
        try {
          // Publish it. If the PAI app holds the link, it does that within a couple of seconds.
          const deadline = Date.now() + 20_000;
          while (link.getInvite(invite.id)?.state === 'new' && Date.now() < deadline) {
            await worker.tick();
            if (link.getInvite(invite.id)?.state === 'new') await new Promise((r) => setTimeout(r, 500));
          }
          if (link.getInvite(invite.id)?.state !== 'open') {
            link.cancelInvite(invite.id);
            throw new UsageError('The relay could not be reached, so no pairing code was made. Check the connection and try again.');
          }
          const shown = link.presentation(invite);
          out(shown.code ? `Pairing code: ${shown.code}   (relay: ${link.config()!.relay})` : `Pairing text for the device to scan as a QR code:\n\n${shown.qr}\n`);
          out(`Valid for 10 minutes, for one device. Invitation ${invite.id}.`);
          if (flags['no-wait']) break;
          out('Waiting for the device ... (Ctrl-C to stop waiting; the code stays valid)');
          for (;;) {
            const current = link.getInvite(invite.id);
            if (!current) { out('The code ran out before a device used it.'); break; }
            if (current.state === 'requested') {
              out('A device asks to be paired:');
              describeRequest(current);
              out(`Approve: pai-node device approve ${invite.id}     Decline: pai-node device decline ${invite.id}`);
              break;
            }
            await worker.tick();
            await new Promise((r) => setTimeout(r, 1500));
          }
        } finally {
          await worker.stop();
        }
        break;
      }

      case 'device requests': {
        const waiting = link.listInvites().filter((i) => i.state === 'requested');
        if (waiting.length === 0) out('No pairing requests are waiting.');
        for (const invite of waiting) describeRequest(invite);
        break;
      }

      case 'device approve': {
        notMoved();
        const invite = link.getInvite(need(rest[0], 'the invitation id'));
        if (!invite || invite.state !== 'requested' || !invite.request) throw new UsageError('There is no pairing request with this id. See: pai-node device requests');
        // Without --grant it gets what it asked for, each entry up to the ceiling it asked for. With --grant
        // the owner narrows: nothing that was not asked for, and no higher ceiling (spec 7.4).
        const grants: GrantInput[] = flags.grant ? flags.grant.map(parseGrantSpec) : requestedGrants(invite.request.requested);
        describeRequest(invite);
        out(grants.length === 0 ? 'It will be paired with no access.' : `It will get: ${grants.map(describeGrant).join('; ')}`);
        for (const g of grants) for (const w of grantWarnings(g)) out(`  ! ${w}`);
        if (!flags.yes) await confirm('Pair this device?');
        const principal = link.approve(invite.id, { name: flags.name, grants });
        out(`Paired ${principal.name} as ${principal.id}.`);
        await sendToDevices();
        break;
      }

      case 'device decline': {
        link.decline(need(rest[0], 'the invitation id'));
        out('Declined.');
        await sendToDevices();
        break;
      }

      case 'device list': {
        const devices = link.devices();
        if (devices.length === 0) out('No devices are paired.');
        for (const d of devices) {
          out(`${d.principal.id}  ${d.principal.name} — ${d.generic_name}, ${d.principal.device!.maker} ${d.principal.device!.model}`);
          out(`  last heard from: ${d.last_seen_at ?? 'never'}; waiting to send: ${d.waiting_to_send}; deletions not yet confirmed: ${d.deletions_pending}`);
          for (const g of d.grants) out(`  ${describeGrant(g)}`);
        }
        // Removed devices, and whether each confirmed that it deleted what it held (spec 7.6).
        const removed = link.removedDevices();
        if (removed.length > 0) out('Removed:');
        for (const r of removed) {
          const how = r.state === 'waiting' ? `told to delete everything on ${r.unpaired_at}; it has not confirmed yet`
            : r.state === 'confirmed' ? `confirmed on ${r.ended_at} that it deleted everything`
              : `did not confirm within 30 days (removed on ${r.unpaired_at}); its copy stops being used 7 days after it last heard from this node`;
          out(`  ${r.id}  ${r.name} — ${r.generic_name}: ${how}`);
        }
        break;
      }

      case 'device remove': {
        const id = need(rest[0], 'the device id');
        if (!flags.yes) await confirm('Remove this device? It is told to delete everything it cached from you.');
        link.unpair(id);
        out('Removed. It can no longer read or propose, and is told to delete everything it cached. "pai-node device list" shows whether it confirmed.');
        await sendToDevices();
        break;
      }

      case 'status': {
        const config = readConfig(home)!;
        const q = owner.queue();
        out(`PAI node ${NODE_VERSION} · PAI Protocol ${protocolSource.spec_version} (protocol commit ${protocolSource.commit.slice(0, 7)})`);
        out(`Home: ${home} · key store: ${config.key_store}`);
        const identity = owner.identity();
        out(identity ? `Identity: ${identity.user_id}` : 'Identity: none yet. Run "pai-node recovery setup" to get a recovery key and enable backups.');
        const cert = owner.certificate();
        if (cert) out(`Node certificate: ${cert.seq}, issued ${cert.issued_at} · relay ${cert.relay}`);
        // After a restore: which backup this node came from, and where each device stood then (spec 10.3).
        const from = n.store.getSecret<{ created_at: string; restored_at: string; streams: { principal: string; uplink_last: number; downlink_last: number; downlink_acked: number }[] }>('restored_from');
        if (from) {
          out(`Restored on ${from.restored_at} from the backup of ${from.created_at}`);
          for (const st of from.streams) out(`  ${st.principal} stood at: received ${st.uplink_last}, sent ${st.downlink_last}, acknowledged ${st.downlink_acked}`);
        }
        const moved = owner.replaced();
        if (moved) out(`STOPPED: a backup under the newer certificate ${moved.seq} was found on ${moved.noticed_at} (${moved.file}). This node serves nobody and writes no backups.`);
        const dir = owner.backupDir();
        out(dir ? `Backups: ${dir} · last written ${owner.lastBackupAt() ?? 'never'} · ${owner.backups().length} on disk${owner.backupPending() && !moved ? ' · a change is waiting to be backed up' : ''}` : 'Backups: no folder set. If this computer is lost, so is your memory. Run "pai-node backup set-folder DIR".');
        out(`Memories: ${owner.listMemories().length} accepted · ${q.pending.length} pending · ${q.quarantined.length} quarantined · ${q.forgets.length} forget requests · ${owner.tombstones().length} tombstones`);
        const agents = owner.listAgents();
        out(`Agents: ${agents.length}`);
        for (const a of agents) out(`  ${a.id}  ${a.name}${a.has_key ? '' : '  (key revoked)'}${a.always_ask ? '  (always ask)' : ''} · ${owner.listGrants(a.id).length} grants`);
        break;
      }

      case 'agent add': {
        const name = need(flags.name, '--name');
        const grants: GrantInput[] = [];
        if (flags.preset) {
          const preset = PRESETS[flags.preset];
          if (!preset) throw new UsageError(`Unknown preset "${flags.preset}". Presets: ${Object.keys(PRESETS).join(', ')}.`);
          grants.push(...preset);
        }
        for (const spec of flags.grant ?? []) grants.push(parseGrantSpec(spec));
        err(`Add agent "${name}" with these grants:`);
        for (const g of grants) err(`  ${describeGrant(g)}`);
        if (grants.length === 0) err('  (none: it will only be able to list categories)');
        for (const g of grants) for (const w of grantWarnings(g)) err(`  ! ${w}`);
        err(GRANT_NOTICE);
        await confirm('Add this agent?');
        const added = owner.addAgent(name, grants);
        out(`Added ${added.principal.id}  ${added.principal.name}`);
        out();
        printKey(n, added.principal.name, added.clientKey);
        break;
      }
      case 'agent list':
        for (const a of owner.listAgents()) {
          out(`${a.id}  ${a.name}${a.has_key ? '' : '  (key revoked)'}${a.always_ask ? '  (always ask)' : ''}${a.confirm_in_conversation === false ? '  (no confirming in chat)' : ''}  · added ${a.created_at}`);
          for (const g of owner.listGrants(a.id)) out(`    ${describeGrant(g)}`);
        }
        break;
      case 'agent rename': {
        const a = owner.renameAgent(need(rest[0], 'the agent'), need(rest[1], 'the new name'));
        out(`Renamed ${a.id} to ${a.name}`);
        break;
      }
      case 'agent always-ask': {
        const on = need(rest[1], 'on or off');
        if (on !== 'on' && on !== 'off') throw new UsageError('Say "on" or "off".');
        const a = owner.setAlwaysAsk(need(rest[0], 'the agent'), on === 'on');
        out(`${a.name}: always ask is ${on}`);
        break;
      }
      case 'agent confirm-in-chat': {
        const on = need(rest[1], 'on or off');
        if (on !== 'on' && on !== 'off') throw new UsageError('Say "on" or "off".');
        const a = owner.setConfirmInConversation(need(rest[0], 'the agent'), on === 'on');
        out(on === 'on' ? `${a.name}: the node may ask you to confirm inside the conversation.` : `${a.name}: items that need you will only wait in the queue.`);
        break;
      }
      case 'agent rotate-key': {
        const r = owner.rotateKey(need(rest[0], 'the agent'));
        out(`New client key for ${r.principal.name}. The old key no longer works.`);
        out();
        printKey(n, r.principal.name, r.clientKey);
        break;
      }
      case 'agent revoke-key': {
        const a = owner.revokeKey(need(rest[0], 'the agent'));
        out(`Revoked the client key of ${a.name}. It takes effect on its next request.`);
        break;
      }
      case 'agent remove': {
        const target = owner.getAgent(need(rest[0], 'the agent'));
        await confirm(`Remove agent "${target.name}" with its key and grants?`);
        owner.removeAgent(target.id);
        out(`Removed ${target.name}. Memories it proposed are kept.`);
        break;
      }

      case 'grant add': {
        const agent = owner.getAgent(need(rest[0], 'the agent'));
        const input: GrantInput = {
          category: need(flags.category, '--category'),
          actions: need(flags.actions, '--actions').split(',') as Action[],
          ...(flags['max-sensitivity'] && { max_sensitivity: flags['max-sensitivity'] as Sensitivity }),
          ...(flags['auto-accept'] && { auto_accept_up_to: flags['auto-accept'] as AutoAccept }),
          ...(flags.expires && { expires_at: flags.expires }),
        };
        err(`Grant to ${agent.name}:`);
        err(`  ${describeGrant(input)}`);
        for (const w of grantWarnings(input)) err(`  ! ${w}`);
        err(GRANT_NOTICE);
        await confirm('Create this grant?');
        out(`Granted: ${describeGrant(owner.addGrant(agent.id, input))}`);
        break;
      }
      case 'grant list':
        for (const g of owner.listGrants(rest[0])) out(`${g.principal}  ${describeGrant(g)}`);
        break;
      case 'grant revoke': {
        const g = owner.revokeGrant(need(rest[0], 'the grant id'));
        out(`Revoked ${g.id} (${g.category}). It takes effect on the agent's next request.`);
        break;
      }

      case 'queue list': {
        const q = owner.queue();
        out(`Waiting for you: ${q.pending.length}`);
        for (const r of q.pending) {
          out(describeMemory(r.memory, [`reasons: ${(r.internal.reasons ?? []).join(', ')}`, r.internal.suggested_category ? `suggested category: ${r.internal.suggested_category}` : undefined, r.memory.derived_from?.length ? `says it is derived from: ${r.memory.derived_from.join(', ')}` : undefined].filter(Boolean) as string[]));
          // Looked up now, not when the proposal arrived: this is what approving it would replace.
          const old = owner.wouldReplace(r);
          if (old) out(`    approving it replaces ${old.id}${old.confirmed ? ' (confirmed by you)' : ''}: "${old.content}" · from ${old.source.name}`);
        }
        out(`\nQuarantined: ${q.quarantined.length}`);
        for (const r of q.quarantined) out(describeMemory(r.memory, [`reasons: ${(r.internal.reasons ?? []).join(', ')}`]));
        out(`\nForget requests: ${q.forgets.length}`);
        for (const f of q.forgets) {
          const who = owner.listAgents().find((a) => a.id === f.request.principal)?.name ?? f.request.principal;
          out(`${f.request.id}  ${who} asks to forget ${f.request.memory_id} (${f.request.reasons.join(', ')})`);
          if (f.memory) out(`    "${f.memory.content}"  · from ${f.memory.source.name}`);
          // The requester's own words: shown as plain text, without characters that could redraw the terminal.
          if (f.request.reason) out(`    In the agent's words: ${cleanText(f.request.reason, 200)}`);
        }
        break;
      }
      case 'queue approve': {
        const approved = owner.approve(need(rest[0], 'the memory id'), { category: flags.category });
        out(`Accepted:\n${describeMemory(approved)}`);
        if (approved.supersedes) out(`    It replaced ${approved.supersedes}, which is now in the history.`);
        break;
      }
      case 'queue reject':
        owner.reject(need(rest[0], 'the memory id'));
        out('Rejected and deleted.');
        break;
      case 'queue release':
        out(`Released:\n${describeMemory(owner.release(need(rest[0], 'the memory id')))}`);
        break;
      case 'queue discard':
        owner.discard(need(rest[0], 'the memory id'));
        out('Discarded.');
        break;
      case 'queue forget-approve': {
        const ids = owner.approveForget(need(rest[0], 'the request id'));
        out(`Forgotten: ${ids.length} version(s).`);
        break;
      }
      case 'queue forget-reject':
        owner.rejectForget(need(rest[0], 'the request id'));
        out('Kept.');
        break;

      case 'memory list': {
        const status = flags.status ? (flags.status.split(',') as Memory['status'][]) : undefined;
        const list = owner.listMemories({ status, category: flags.category });
        if (flags.json) out(JSON.stringify(list, null, 2));
        else for (const m of list) out(describeMemory(m));
        break;
      }
      case 'memory show':
        out(JSON.stringify(owner.getMemory(need(rest[0], 'a memory id or slot')).memory, null, 2));
        break;
      case 'memory history':
        for (const m of owner.history(need(rest[0], 'a memory id or slot'))) out(describeMemory(m));
        break;
      case 'memory add': {
        let value: Record<string, unknown> | undefined;
        if (flags.value) {
          try { value = JSON.parse(flags.value); } catch { throw new UsageError('--value must be a JSON object.'); }
        }
        const input: ProposalInput = {
          category: need(flags.category, '--category'),
          content: need(flags.content, '--content'),
          ...(flags.key && { key: flags.key }),
          ...(value && { value }),
          ...(flags.lang && { lang: flags.lang }),
          ...(flags['valid-until'] && { valid_until: flags['valid-until'] }),
        };
        const r = owner.addMemory(input, { force: flags.force });
        out(`${r.status} (${r.reasons.join(', ')})  ${r.id}`);
        if (r.status === 'quarantined') out('It looks risky, so it was quarantined. Release it with "pai-node queue release", or add it again with --force.');
        break;
      }
      case 'memory confirm':
        out(describeMemory(owner.confirm(need(rest[0], 'the memory id'))));
        break;
      case 'memory forget': {
        const rec = owner.getMemory(need(rest[0], 'a memory id or slot'));
        await confirm(`Forget "${rec.memory.content}" and its whole history? This cannot be undone.`);
        const r = owner.forget(rec.memory.id);
        out(r.deleted ? 'Deleted the waiting proposal.' : `Forgotten: ${r.forgotten.length} version(s). Tombstones kept.`);
        if (!r.deleted) {
          const holding = link.deletionProgress(r.forgotten).told;
          if (holding > 0) out(`Removing it from ${holding} device(s). "pai-node device list" shows deletions not yet confirmed.`);
          await sendToDevices();
          // Memories derived from it are not forgotten with it (spec 3.5): the owner is shown them.
          const derived = owner.derivedFromForgotten().filter((d) => d.from.some((id) => r.forgotten.includes(id)));
          if (derived.length > 0) {
            out('These memories say they were derived from it. They were not forgotten. Forget them too with "pai-node memory forget <id>":');
            for (const d of derived) out(`  ${describeMemory(d.memory)}`);
          }
        }
        break;
      }
      case 'memory derived': {
        const derived = owner.derivedFromForgotten();
        if (derived.length === 0) out('No memory is derived from a forgotten one.');
        for (const d of derived) out(`${describeMemory(d.memory)}\n    derived from forgotten: ${d.from.join(', ')}`);
        break;
      }

      case 'export': {
        const dir = resolve(need(flags.out, '--out'));
        const envName = flags['passphrase-env'];
        const passphrase = envName ? process.env[envName] : undefined;
        if (envName && !passphrase) throw new UsageError(`The environment variable ${envName} is empty.`);
        if (!passphrase) {
          err(EXPORT_WARNING);
          await confirm(`Write an unencrypted export to ${dir}?`);
        }
        const file = owner.exportData({ history: flags.history });
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        const stamp = file.exported_at.replace(/[:.]/g, '-');
        if (passphrase) {
          const path = join(dir, `pai-export-${stamp}.sealed.json`);
          writeFileSync(path, JSON.stringify(owner.sealExport(file, passphrase)) + '\n', { mode: 0o600 });
          out(`Wrote ${path} (sealed with your passphrase; ${file.memories.length} memories)`);
        } else {
          const path = join(dir, `pai-export-${stamp}.json`);
          const md = join(dir, `pai-export-${stamp}.md`);
          writeFileSync(path, JSON.stringify(file, null, 2) + '\n', { mode: 0o600 });
          writeFileSync(md, owner.exportMarkdown(file), { mode: 0o600 });
          out(`Wrote ${path} (${file.memories.length} memories${file.history ? `, ${file.history.length} superseded versions` : ''})`);
          out(`Wrote ${md} (readable copy, not for import)`);
        }
        break;
      }
      case 'import': {
        // "import <file>": the file is the first positional after the command.
        throw new UsageError('Usage: pai-node import <file> [--trusted]');
      }
      case 'bridge export': {
        const filters = (flags.categories ?? '*').split(',').map((s) => s.trim()).filter(Boolean);
        err(BRIDGE_WARNING);
        await confirm(`Export the categories ${filters.join(', ')} as plain text?`);
        const r = owner.bridgeExport(filters);
        if (flags.out) {
          writeFileSync(resolve(flags.out), r.text, { mode: 0o600 });
          out(`Wrote ${resolve(flags.out)} (${r.count} memories)`);
        } else {
          out(r.text);
        }
        break;
      }

      case 'backup set-folder': {
        const dir = owner.setBackupDir(need(rest[0], 'the folder'));
        out(`Backups will go to ${dir}: one a day, and one within minutes of anything a restore must not lose. They are encrypted under this node's backup key.`);
        if (owner.identity()) {
          const b = owner.backupNow();
          out(`Wrote the first one: ${b.path}`);
        } else {
          out('This node has no recovery key yet, so no backup was written. Run "pai-node recovery setup".');
        }
        break;
      }
      case 'backup now': {
        const b = owner.backupNow(flags.out ? { dir: flags.out } : {});
        out(`Wrote ${b.path} (${b.memories} memory records, encrypted)`);
        if (b.deleted.length > 0) out(`Deleted ${b.deleted.length} backup(s) older than 30 days.`);
        break;
      }
      case 'backup list': {
        const dir = owner.backupDir();
        if (!dir) throw new UsageError('No backup folder is set. Run "pai-node backup set-folder DIR".');
        const list = owner.backups();
        out(`${list.length} backup(s) of this identity in ${dir}`);
        for (const b of list) out(`${b.header.created_at}  certificate ${b.header.seq}  ${String(b.bytes).padStart(9)} bytes  ${b.path}`);
        break;
      }
      case 'recovery setup': {
        const r = owner.setupRecovery({ relay: flags.relay });
        out(`Created the identity ${r.identity.user_id} for this node, and its first certificate (relay ${owner.certificate()!.relay}).`);
        showRecoveryKey(r.recoveryKey);
        break;
      }
      case 'recovery verify': {
        const ok = owner.verifyRecoveryKey(await askRecoveryKey());
        if (!ok) throw new UsageError('That is NOT this node\'s recovery key. Check what you wrote down.');
        out('That is this node\'s recovery key.');
        break;
      }

      case 'audit': {
        const principal = flags.agent ? owner.getAgent(flags.agent).id : undefined;
        const entries = owner.auditLog({ limit: flags.limit ? Number(flags.limit) : 50, principal });
        if (flags.json) out(JSON.stringify(entries, null, 2));
        else for (const e of entries.reverse()) out(`${e.at}  ${e.principal.padEnd(30)}  ${e.action.padEnd(22)}  ${e.outcome}${e.memory_ids.length ? '  ' + e.memory_ids.join(',') : ''}${e.detail ? '  ' + JSON.stringify(e.detail) : ''}`);
        break;
      }
      case 'sweep': {
        const r = owner.sweep();
        out(`Deleted ${r.proposals} waiting proposals and ${r.forget_requests} forget requests older than 30 days; forgot ${r.expired} long-expired memories; pruned ${r.audit} audit entries.`);
        break;
      }

      default: {
        if (cmd === 'import') {
          const path = resolve(need(sub, 'the export file'));
          if (!existsSync(path)) throw new UsageError(`No such file: ${path}`);
          const envName = flags['passphrase-env'];
          const file = owner.openExport(readFileSync(path, 'utf8'), envName ? process.env[envName] : undefined);
          const r = owner.importData(file, { trusted: flags.trusted });
          const count = (s: string) => r.results.filter((x) => x.result?.status === s).length;
          out(`Import ${r.batch}: ${r.results.length} memories — ${count('accepted')} accepted, ${count('pending')} waiting for you, ${count('quarantined')} quarantined, ${r.results.filter((x) => x.error).length} failed.`);
          for (const x of r.results.filter((x) => x.error)) out(`  failed ${x.original_id} (${x.category}): ${x.error}`);
          if (!flags.trusted) out('The import was not marked --trusted, so every item waits in the queue: pai-node queue list');
          break;
        }
        throw new UsageError(`Unknown command "${[cmd, sub].filter(Boolean).join(' ')}". See "pai-node --help".`);
      }
    }
    // Whatever this command changed that a restore must not lose goes into a backup before the
    // command ends (spec 10.3), so it does not depend on another process running soon.
    try {
      owner.backupIfDue();
    } catch (e) {
      err(`pai-node: the backup could not be written (${e instanceof Error ? e.message : 'unexpected error'}). It will be tried again.`);
    }
  } finally {
    n.store.close();
  }
}

main().catch((e: unknown) => {
  if (e instanceof UsageError || e instanceof LinkError || e instanceof OwnerError || e instanceof ToolError || e instanceof BackupError || e instanceof CertificateError || e instanceof RecoveryKeyError || e instanceof NotInitializedError || e instanceof NodeLockedError) {
    err(e.message);
  } else {
    err(e instanceof Error ? (e.stack ?? e.message) : String(e));
  }
  process.exitCode = 1;
});

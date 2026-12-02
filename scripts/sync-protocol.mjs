#!/usr/bin/env node
// Copies the PAI protocol artifacts this node serves and tests against from
// the protocol repository into ./protocol, and records the source commit.
//
// The tool definitions, schemas and conformance corpus are never retyped in
// this repository: they are copied from a commit of the protocol repo, and the
// taxonomy tables (spec sections 4.2 and 4.6) are parsed out of the spec text.
//
//   node scripts/sync-protocol.mjs                 copy from ../protocol (or $PAI_PROTOCOL_DIR)
//   node scripts/sync-protocol.mjs --if-available  copy if the source exists, else verify the vendored copy
//   node scripts/sync-protocol.mjs --check         verify the vendored copy against SOURCE.json
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const dest = join(root, 'protocol');
const src = resolve(process.env.PAI_PROTOCOL_DIR ?? join(root, '..', 'protocol'));
const args = new Set(process.argv.slice(2));

const COPY = [
  'schemas/memory.schema.json',
  'schemas/slots.schema.json',
  'schemas/grant.schema.json',
  'schemas/identity.schema.json',
  'schemas/export.schema.json',
  'schemas/backup-archive.schema.json',
  'schemas/inbox.schema.json',
  'schemas/tools/memory_profile.json',
  'schemas/tools/memory_search.json',
  'schemas/tools/memory_get.json',
  'schemas/tools/memory_propose.json',
  'schemas/tools/memory_forget.json',
  'schemas/tools/memory_categories.json',
  'conformance/write-validation-corpus.json',
  'conformance/crypto-vectors.json',
];
/** What the Python and Dart device SDKs need: the schemas of inbox objects, and the tool definition that holds the standard notice. */
const SDK_FILES = ['schemas/memory.schema.json', 'schemas/slots.schema.json', 'schemas/grant.schema.json', 'schemas/identity.schema.json', 'schemas/inbox.schema.json', 'schemas/tools/memory_get.json'];
const SPEC = 'spec/pai-spec-0.1.md';
const GENERATED = 'taxonomy.json';

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const git = (...a) => execFileSync('git', ['-C', src, ...a], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

function verify() {
  const manifestPath = join(dest, 'SOURCE.json');
  if (!existsSync(manifestPath)) throw new Error(`No vendored protocol copy at ${dest}. Run "npm run sync:protocol" with the protocol repo checked out.`);
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  for (const [path, hash] of Object.entries(manifest.files)) {
    const actual = sha256(readFileSync(join(dest, path)));
    if (actual !== hash) throw new Error(`Vendored protocol file ${path} does not match SOURCE.json (expected ${hash}, got ${actual}).`);
  }
  console.error(`protocol: vendored copy verified (commit ${manifest.commit.slice(0, 7)}, ${Object.keys(manifest.files).length} files)`);
}

/** Splits one Markdown table row into trimmed cells. Escaped pipes (\|) stay inside their cell. */
function cells(line) {
  const out = [];
  let cur = '';
  const body = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  for (let i = 0; i < body.length; i++) {
    if (body[i] === '\\' && body[i + 1] === '|') { cur += '|'; i++; }
    else if (body[i] === '|') { out.push(cur.trim()); cur = ''; }
    else cur += body[i];
  }
  out.push(cur.trim());
  return out;
}

function section(spec, heading, nextHeading) {
  const start = spec.indexOf(heading);
  const end = spec.indexOf(nextHeading, start + heading.length);
  if (start < 0 || end < 0) throw new Error(`Spec section not found: ${heading}`);
  return spec.slice(start, end);
}

function tableRows(text) {
  return text.split('\n').filter((l) => l.startsWith('|') && !/^\|\s*-/.test(l)).slice(1).map(cells);
}

const CATEGORY_RE = /^[a-z][a-z0-9_]{0,31}(?:\.[a-z][a-z0-9_]{0,31}){0,4}$/;
const LEVELS = ['low', 'medium', 'high', 'restricted'];

function parseTaxonomy(spec) {
  const categories = [];
  let extension = null;
  for (const row of tableRows(section(spec, '### 4.2 Core categories', '### 4.3 Sensitivity'))) {
    const [catCell, holds, sensitivity, subs] = row;
    const category = catCell.replace(/`/g, '');
    if (category === 'x') {
      const floor = LEVELS.find((l) => sensitivity.includes(l));
      if (!floor) throw new Error('Cannot read the sensitivity floor of maker extensions from spec 4.2');
      extension = { category: 'x', description: holds, floor };
      continue;
    }
    if (!LEVELS.includes(sensitivity)) throw new Error(`Unexpected default sensitivity "${sensitivity}" for ${category} in spec 4.2`);
    const subcategories = [...subs.matchAll(/`([^`]+)`/g)]
      // "work.project.<name>" names a family; list its fixed prefix.
      .map((m) => m[1].replace(/\.<[^>]+>$/, ''))
      .filter((s) => CATEGORY_RE.test(s) && s.startsWith(category + '.'));
    categories.push({ category, description: holds, default_sensitivity: sensitivity, restricted: sensitivity === 'restricted', subcategories });
  }
  // Since protocol commit 4a2acec the maker extensions are no row of the table: a sentence below it gives their floor.
  if (!extension) {
    const sentence = /`x` is not a core category\. It holds maker extensions[^`]*, whose floor is `(low|medium|high|restricted)`\./.exec(spec);
    if (sentence) extension = { category: 'x', description: 'Maker extensions (§4.5)', floor: sentence[1] };
  }
  if (categories.length !== 12 || !extension) throw new Error(`Expected 12 core categories and the floor of maker extensions in spec 4.2, found ${categories.length}`);

  const slots = [];
  for (const row of tableRows(section(spec, '### 4.6 Registered slots', '**Rules**\n- A memory in `schedule.today#focus`'))) {
    const slot = row[0].replace(/`/g, '');
    const example = row[row.length - 1].replace(/^"|"$/g, '');
    if (!/^[a-z0-9_.]+#[a-z][a-z0-9_]*$/.test(slot)) throw new Error(`Unexpected slot "${slot}" in spec 4.6`);
    slots.push({ slot, example });
  }
  if (slots.length === 0) throw new Error('No registered slots found in spec 4.6');
  return { categories, extension, slots };
}

function sync() {
  const commit = git('rev-parse', 'HEAD').trim();
  const committedAt = git('show', '-s', '--format=%cI', 'HEAD').trim();
  const dirty = git('status', '--porcelain', '--', 'schemas', 'conformance', 'spec').trim() !== '';
  if (dirty) console.error('protocol: the protocol working tree has uncommitted changes; copying the committed versions (HEAD) only');
  let remote = '';
  try { remote = git('remote', 'get-url', 'origin').trim().replace(/^https:\/\/[^@/]+@/, 'https://'); } catch { /* no remote */ }

  rmSync(dest, { recursive: true, force: true });
  const files = {};
  const put = (path, content) => {
    const target = join(dest, path);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, content);
    files[path] = sha256(Buffer.from(content));
  };
  // Always read from the commit, never the working tree, so the copy matches the recorded commit.
  for (const path of COPY) put(path, git('show', `HEAD:${path}`));
  // The Python device SDK validates against the same schemas. It carries its own copy of the few
  // files it needs, written here so the two can never be from different commits.
  const sdk = join(root, 'sdk', 'python', 'src', 'pai_device', 'protocol');
  if (existsSync(join(root, 'sdk', 'python'))) {
    rmSync(sdk, { recursive: true, force: true });
    mkdirSync(sdk, { recursive: true });
    for (const path of SDK_FILES) writeFileSync(join(sdk, path.split('/').pop()), git('show', `HEAD:${path}`));
    writeFileSync(join(sdk, 'SOURCE.json'), JSON.stringify({ commit, files: SDK_FILES.map((f) => f.split('/').pop()) }, null, 2) + '\n');
  }
  const spec = git('show', `HEAD:${SPEC}`);
  put(GENERATED, JSON.stringify(parseTaxonomy(spec), null, 2) + '\n');
  if (existsSync(join(root, 'sdk', 'python'))) writeFileSync(join(root, 'sdk', 'python', 'src', 'pai_device', 'protocol', GENERATED), JSON.stringify(parseTaxonomy(spec), null, 2) + '\n');
  // The Dart device SDK runs inside apps, where package files cannot be read at run time. Its copy is one
  // generated Dart file that holds the same schemas as text.
  const dart = join(root, 'sdk', 'dart', 'lib', 'src');
  if (existsSync(join(root, 'sdk', 'dart'))) {
    mkdirSync(dart, { recursive: true });
    // A JSON string is a Dart string once "$" is escaped.
    const lit = (text) => JSON.stringify(text).replace(/\$/g, '\\$');
    const schemaFiles = SDK_FILES.filter((f) => f.endsWith('.schema.json'));
    const notice = JSON.parse(git('show', 'HEAD:schemas/tools/memory_get.json')).outputSchema.$defs.notice.const;
    const restricted = parseTaxonomy(spec).categories.filter((c) => c.restricted).map((c) => c.category);
    writeFileSync(join(dart, 'protocol_data.dart'), [
      '// Generated by scripts/sync-protocol.mjs from the protocol repository. Do not edit by hand.',
      '// ignore_for_file: lines_longer_than_80_chars, prefer_single_quotes',
      '',
      '/// The protocol commit these files were copied from.',
      `const String protocolCommit = ${lit(commit)};`,
      '',
      '/// The notice that opens every result carrying memories (spec 5.2.3).',
      `const String protocolNotice = ${lit(notice)};`,
      '',
      '/// Top-level categories whose memories are restricted (spec 4.4).',
      `const List<String> protocolRestricted = [${restricted.map(lit).join(', ')}];`,
      '',
      '/// The protocol schemas, by file name, as JSON text.',
      'const Map<String, String> protocolSchemas = {',
      ...schemaFiles.map((f) => `  ${lit(f.split('/').pop())}: ${lit(JSON.stringify(JSON.parse(git('show', `HEAD:${f}`))))},`),
      '};',
      '',
    ].join('\n'));
  }

  const manifest = {
    note: 'Generated by scripts/sync-protocol.mjs. Do not edit files in this folder by hand.',
    repository: remote || 'pai-network/pai-protocol',
    commit,
    committed_at: committedAt,
    spec_version: '0.1',
    spec_sha256: sha256(Buffer.from(spec)),
    generated: { [GENERATED]: `parsed from ${SPEC} sections 4.2 and 4.6` },
    files,
  };
  writeFileSync(join(dest, 'SOURCE.json'), JSON.stringify(manifest, null, 2) + '\n');
  console.error(`protocol: copied ${Object.keys(files).length} files from ${src} at commit ${commit.slice(0, 7)}`);
}

try {
  const haveSource = existsSync(join(src, '.git')) && existsSync(join(src, SPEC));
  if (args.has('--check')) verify();
  else if (haveSource) { sync(); verify(); }
  else if (args.has('--if-available')) verify();
  else throw new Error(`Protocol repository not found at ${src}. Set PAI_PROTOCOL_DIR.`);
} catch (err) {
  console.error(`protocol: ${err.message}`);
  process.exit(1);
}

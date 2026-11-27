// Signs the Mac app so that other Macs open it: every program in the bundle with the hardened runtime,
// then notarization by Apple, the ticket stapled on, and a disk image beside the zip.
//
// Two things come from the environment and are never written anywhere:
//
//   PAI_SIGN_IDENTITY    the "Developer ID Application: ..." identity in the keychain (name or hash)
//   PAI_NOTARY_PROFILE   a notarytool keychain profile (xcrun notarytool store-credentials NAME)
//
// Without an identity the app is signed ad hoc, as before: it runs on the Mac that built it and no other.
// The same code signs both ways, so the ad hoc build already runs under the hardened runtime.
import { execFileSync } from 'node:child_process';
import { closeSync, lstatSync, mkdtempSync, openSync, readdirSync, readSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';

const MACH_O = new Set([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0xbebafeca]);
const BUNDLE = /\.(app|framework|xpc)$/;

function head(file) {
  const bytes = Buffer.alloc(16);
  const fd = openSync(file, 'r');
  try {
    return readSync(fd, bytes, 0, 16, 0) < 16 ? null : bytes;
  } finally {
    closeSync(fd);
  }
}

/** 'executable' or 'library' for a Mach-O file, null for anything else. */
function machO(file) {
  const bytes = head(file);
  if (!bytes) return null;
  const magic = bytes.readUInt32BE(0);
  if (!MACH_O.has(magic)) return null;
  if (magic === 0xcafebabe || magic === 0xbebafeca) {
    // A universal file holds one image per architecture; its kind is that of the first.
    const offset = magic === 0xcafebabe ? bytes.readUInt32BE(16) : bytes.readUInt32LE(16);
    const inner = Buffer.alloc(16);
    const fd = openSync(file, 'r');
    try {
      if (readSync(fd, inner, 0, 16, offset) < 16) return null;
    } finally {
      closeSync(fd);
    }
    return fileType(inner) === 2 ? 'executable' : 'library';
  }
  return fileType(bytes) === 2 ? 'executable' : 'library';
}

/** The filetype field of a Mach-O header, in whichever byte order the header is written. */
function fileType(header) {
  const magic = header.readUInt32BE(0);
  return magic === 0xfeedface || magic === 0xfeedfacf ? header.readUInt32BE(12) : header.readUInt32LE(12);
}

/** A process the app runs as itself: the main program of the app or of one of its helper apps. Only these hold entitlements. */
export const holdsEntitlements = (path) => /\.app\/Contents\/MacOS\/[^/]+$/.test(path);

/** Every Mach-O file and every nested bundle under `root`, deepest first. Symbolic links are not followed. */
export function inventory(root) {
  const files = [];
  const bundles = [];
  const walk = (dir, depth) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        if (BUNDLE.test(name)) bundles.push({ path, depth });
        walk(path, depth + 1);
      } else if (stat.isFile()) {
        const kind = machO(path);
        if (kind) files.push({ path, depth, kind });
      }
    }
  };
  walk(root, 1);
  const deepestFirst = (a, b) => b.depth - a.depth || a.path.localeCompare(b.path);
  return { files: files.sort(deepestFirst), bundles: bundles.sort(deepestFirst) };
}

const run = (command, args, options = {}) => execFileSync(command, args, { stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', ...options });

/**
 * Runs codesign. If it fails, the error says what failed without the identity: Node's own error would
 * repeat the whole command line, and the identity holds a person's or a company's name and team id.
 */
export function codesign(args, identity) {
  try {
    return run('codesign', args);
  } catch (err) {
    const said = String(err.stderr ?? '').split(identity).join('<identity>').trim();
    const target = args[args.length - 1];
    throw new Error(`codesign failed on ${target}${said ? `: ${said}` : ''}\nIf macOS asked for access to the signing key and was refused, or the timestamp service could not be reached, run the build again.`);
  }
}

/**
 * Checks, before a build starts, that the keychain holds the signing identity and that the notary profile
 * works. Throws with what to do. The messages never repeat the identity: it holds a person's name.
 */
export function checkSigningSetup(identity, profile) {
  const listed = run('security', ['find-identity', '-v', '-p', 'codesigning']);
  // The whole name or the whole hash, not a part of one: a part could match more than one certificate.
  const matching = listed.split('\n').filter((l) => {
    const found = /^\s*\d+\) ([0-9A-F]{40}) "(.*)"/.exec(l);
    return found !== null && (found[1] === identity.toUpperCase() || found[2] === identity);
  });
  if (matching.length > 1) throw new Error('More than one identity in the keychain has the name in PAI_SIGN_IDENTITY. Give its 40-character hash instead.');
  const [line] = matching;
  if (!line) throw new Error('The keychain holds no code-signing identity that matches PAI_SIGN_IDENTITY exactly (its full name, or its 40-character hash). List them with: security find-identity -v -p codesigning');
  if (!line.includes('Developer ID Application')) {
    throw new Error('PAI_SIGN_IDENTITY names an identity that is not a "Developer ID Application" certificate. Only that kind makes an app other Macs open. Create one in Xcode: Settings, Accounts, Manage Certificates.');
  }
  try {
    run('xcrun', ['notarytool', 'history', '--keychain-profile', profile]);
  } catch (err) {
    throw new Error(`The notary profile "${profile}" does not work: ${String(err.stderr ?? err.message).trim().split('\n')[0]}\nCreate it with: xcrun notarytool store-credentials ${profile}`);
  }
}

/**
 * Signs the bundle from the inside out: loose programs and libraries first, then each nested bundle,
 * then the app. `--deep` is not used: it signs in an order of its own and gives every file the same
 * options, and Apple advises against it for exactly this job.
 */
export function signApp(bundle, { identity, entitlements, log = () => undefined }) {
  const adHoc = identity === '-';
  const base = ['--force', '--sign', identity, '--options', 'runtime', adHoc ? '--timestamp=none' : '--timestamp'];
  const sign = (path, entitled) => codesign([...base, ...(entitled ? ['--entitlements', entitlements] : []), path], identity);
  const { files, bundles } = inventory(bundle);
  log(`signing ${files.length} programs and libraries and ${bundles.length + 1} bundles. The first time a key is used, macOS asks for access to it: choose "Always Allow", or it asks again for every file.`);
  // Entitlements belong to the processes the app runs as itself: its own program and its helper apps'.
  // The crash reporter, the updater's helper and the libraries get none.
  for (const f of files) sign(f.path, f.kind === 'executable' && holdsEntitlements(f.path));
  for (const b of bundles) sign(b.path, b.path.endsWith('.app'));
  sign(bundle, true);
  log(`signed ${files.length} programs and libraries and ${bundles.length + 1} bundles${adHoc ? ' (ad hoc)' : ''}`);
  run('codesign', ['--verify', '--deep', '--strict', bundle]);
  return { files: files.length, bundles: bundles.length + 1 };
}

/** The entitlements for an ad hoc build: the real ones, plus what a signature without a team needs. */
export function adHocEntitlements(real, dir) {
  // The hardened runtime loads only libraries signed by Apple or by the app's own team. An ad hoc
  // signature has no team, so the app could not load its own framework. A Developer ID build does
  // not get this entitlement.
  const out = join(dir, 'entitlements.adhoc.plist');
  writeFileSync(out, real.replace('</dict>', '  <key>com.apple.security.cs.disable-library-validation</key>\n  <true/>\n</dict>'));
  return out;
}

/** Sends a file to Apple's notary service and waits for the verdict. Throws with Apple's log if it is refused. */
export function notarize(file, profile, log = () => undefined) {
  log(`sending ${basename(file)} to Apple's notary service (this takes a few minutes)`);
  let answer;
  try {
    answer = JSON.parse(run('xcrun', ['notarytool', 'submit', file, '--keychain-profile', profile, '--wait', '--timeout', '45m', '--output-format', 'json'], { maxBuffer: 16 * 1024 * 1024 }));
  } catch (err) {
    throw new Error(`notarytool could not submit ${basename(file)}: ${String(err.stderr ?? err.message).trim()}`);
  }
  if (answer.status !== 'Accepted') {
    let details = '';
    try {
      details = run('xcrun', ['notarytool', 'log', answer.id, '--keychain-profile', profile]);
    } catch { /* the status alone is reported */ }
    throw new Error(`Apple did not notarize ${basename(file)}: ${answer.status}\n${details}`);
  }
  log(`notarized ${basename(file)} (submission ${answer.id})`);
}

export function staple(path) {
  run('xcrun', ['stapler', 'staple', path]);
  run('xcrun', ['stapler', 'validate', path]);
}

export function zipApp(bundle, out) {
  rmSync(out, { force: true });
  run('ditto', ['-c', '-k', '--keepParent', bundle, out]);
}

/** A disk image with the app and a link to Applications, to drag one onto the other. */
export function makeDmg(bundle, out, volumeName) {
  const stage = mkdtempSync(join(tmpdir(), 'pai-dmg-'));
  try {
    run('ditto', [bundle, join(stage, basename(bundle))]);
    symlinkSync('/Applications', join(stage, 'Applications'));
    rmSync(out, { force: true });
    run('hdiutil', ['create', '-volname', volumeName, '-srcfolder', stage, '-fs', 'HFS+', '-format', 'UDZO', '-ov', out]);
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

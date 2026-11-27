// Checks the packaged Mac app the way a download is checked: unpacks the zip and the disk image into a
// temporary folder, marks the copies as downloaded by a browser, and asks macOS whether it would open them.
//
//   npm run check-download
//
// Exits with an error if a Developer ID build would be refused. An ad hoc build is reported as what it
// is: fine on this Mac, refused on every other.
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const desktop = fileURLToPath(new URL('..', import.meta.url));
const out = join(process.env.PAI_DESKTOP_BUILD_DIR ?? join(desktop, 'build'), 'out');
const self = JSON.parse(readFileSync(join(desktop, 'package.json'), 'utf8'));
const name = `${self.productName}.app`;
// Nothing here may wait for a person: a program that macOS holds back with a dialog is given up on.
const run = (command, args) => spawnSync(command, args, { encoding: 'utf8', timeout: 60_000 });
const text = (r) => `${r.stdout ?? ''}${r.stderr ?? ''}`.trim();
let failed = 0;
const check = (ok, line, detail = '') => {
  console.log(`${ok ? 'ok    ' : 'FAILED'}  ${line}${detail && !ok ? `\n          ${detail.split('\n').join('\n          ')}` : ''}`);
  if (!ok) failed += 1;
};

const zip = readdirSync(out).find((f) => f.endsWith('.zip') && !f.includes('.notarize.'));
const dmg = readdirSync(out).find((f) => f.endsWith('.dmg'));
if (!zip) throw new Error(`No zip in ${out}. Run "npm run package" first.`);

const work = mkdtempSync(join(tmpdir(), 'pai-download-'));
let mounted;
try {
  // What a browser leaves on a file it downloaded. Gatekeeper checks an app the first time it is opened with this on it.
  const quarantine = (path) => execFileSync('xattr', ['-r', '-w', 'com.apple.quarantine', `0083;${Math.floor(Date.now() / 1000).toString(16)};Safari;`, path]);

  execFileSync('ditto', ['-x', '-k', join(out, zip), join(work, 'from-zip')]);
  const app = join(work, 'from-zip', name);

  const details = text(run('codesign', ['-d', '--verbose=2', app]));
  const adHoc = /Signature=adhoc/.test(details);
  check(run('codesign', ['--verify', '--deep', '--strict', app]).status === 0, 'every signature in the app is valid');
  check(/flags=0x[0-9a-f]+\([^)]*runtime/.test(details), 'the app runs under the hardened runtime');
  const entitlements = text(run('codesign', ['-d', '--entitlements', '-', app]));
  check(entitlements.includes('com.apple.security.cs.allow-jit'), 'it holds the entitlement its JavaScript engine needs');

  // An ad hoc build is not marked as downloaded: macOS would stop it with a dialog, which is the very
  // thing an ad hoc build cannot avoid. A Developer ID build is marked, judged by Gatekeeper, and run
  // only if Gatekeeper accepts it.
  let accepted = adHoc;
  if (!adHoc) {
    quarantine(app);
    check(/Authority=Developer ID Application/.test(details), 'signed with a Developer ID Application certificate');
    check(/Timestamp=/.test(details), 'the signature carries a secure timestamp');
    check(!entitlements.includes('disable-library-validation') && !entitlements.includes('get-task-allow'), 'no entitlement beyond what it needs');
    check(run('xcrun', ['stapler', 'validate', app]).status === 0, 'the notarization ticket is stapled to the app');
    const gate = run('spctl', ['-a', '-vvv', '-t', 'exec', app]);
    accepted = gate.status === 0 && /source=Notarized Developer ID/.test(text(gate));
    check(accepted, 'Gatekeeper accepts the downloaded copy from the zip as notarized', text(gate));
  }
  if (!accepted) throw new Error('The downloaded copy would be stopped by macOS. It is not run.');

  // The memory server is started by AI clients with the app's own binary acting as Node.
  const binary = join(app, 'Contents', 'MacOS', self.productName);
  const asNode = spawnSync(binary, ['-e', 'let s = 0; for (let i = 0; i < 2e7; i++) s += i % 7; console.log(`node ${process.versions.node} ${s}`)'], { encoding: 'utf8', timeout: 60_000, env: { PATH: process.env.PATH, HOME: process.env.HOME, ELECTRON_RUN_AS_NODE: '1' } });
  check(asNode.status === 0 && asNode.stdout.startsWith('node '), 'the binary still runs as Node, which is how AI clients start the memory server', text(asNode));
  const cli = spawnSync(binary, [join(app, 'Contents', 'Resources', 'app', 'node', 'dist', 'cli.js'), '--version'], { encoding: 'utf8', timeout: 60_000, env: { PATH: process.env.PATH, HOME: process.env.HOME, ELECTRON_RUN_AS_NODE: '1' } });
  check(cli.status === 0, `it runs the node's command line (${text(cli).split('\n')[0]})`, text(cli));

  if (adHoc) {
    console.log('\nThis build is signed ad hoc. It runs on the Mac that built it; any other Mac refuses it.');
    console.log('For a build to hand out, package with PAI_SIGN_IDENTITY and PAI_NOTARY_PROFILE set (see the README).');
  } else {
    check(Boolean(dmg), 'a disk image was built');
    if (dmg) {
      const image = join(work, dmg);
      execFileSync('cp', [join(out, dmg), image]);
      quarantine(image);
      check(run('xcrun', ['stapler', 'validate', image]).status === 0, 'the ticket is stapled to the disk image');
      const open = run('spctl', ['-a', '-vvv', '-t', 'open', '--context', 'context:primary-signature', image]);
      check(open.status === 0 && /source=Notarized Developer ID/.test(text(open)), 'Gatekeeper accepts the downloaded disk image', text(open));
      mounted = join(work, 'volume');
      execFileSync('hdiutil', ['attach', image, '-nobrowse', '-readonly', '-mountpoint', mounted], { stdio: 'ignore' });
      const inside = run('spctl', ['-a', '-vvv', '-t', 'exec', join(mounted, name)]);
      check(inside.status === 0 && /source=Notarized Developer ID/.test(text(inside)), 'and the app inside it', text(inside));
      check(existsSync(join(mounted, 'Applications')), 'the image holds a link to Applications to drag the app onto');
    }
  }
} finally {
  if (mounted) spawnSync('hdiutil', ['detach', mounted, '-force'], { stdio: 'ignore' });
  rmSync(work, { recursive: true, force: true });
}
console.log(failed === 0 ? '\nAll checks passed.' : `\n${failed} check(s) FAILED.`);
process.exitCode = failed === 0 ? 0 : 1;

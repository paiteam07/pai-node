// Builds the desktop app: stages the node and this shell into build/app, then packages it with
// the Electron runtime into build/out. Run from the repository after `npm run build` in the node:
//
//   npm run package
//
// The app is not packed into an archive (asar): MCP clients start the node from files inside the
// app, with the app's own binary acting as Node, and plain files keep that simple and readable.
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { packager } from '@electron/packager';
import { appIcon } from './icon.mjs';
import { adHocEntitlements, checkSigningSetup, makeDmg, notarize, signApp, staple, zipApp } from './sign.mjs';

const desktop = fileURLToPath(new URL('..', import.meta.url));
const nodeRepo = join(desktop, '..');
// PAI_DESKTOP_BUILD_DIR builds somewhere else, for example while an app started from build/ is still running:
// this script empties its output folder first.
const build = process.env.PAI_DESKTOP_BUILD_DIR ? resolve(process.env.PAI_DESKTOP_BUILD_DIR) : join(desktop, 'build');
const staged = join(build, 'app');
const run = (command, args, cwd) => execFileSync(command, args, { cwd, stdio: 'inherit' });

if (!existsSync(join(nodeRepo, 'dist', 'ui.js'))) throw new Error('Build the node first: run "npm run build" in the repository root.');
const self = JSON.parse(readFileSync(join(desktop, 'package.json'), 'utf8'));
const node = JSON.parse(readFileSync(join(nodeRepo, 'package.json'), 'utf8'));
const electronVersion = createRequire(import.meta.url)('electron/package.json').version;

// 0. A build to hand out needs two things from the environment. They are checked before anything is built
//    or removed, so a missing one costs seconds, not a build.
const identity = process.env.PAI_SIGN_IDENTITY || '-';
const profile = process.env.PAI_NOTARY_PROFILE;
if (process.platform === 'darwin' && identity !== '-') {
  if (!profile) throw new Error('PAI_SIGN_IDENTITY is set but PAI_NOTARY_PROFILE is not. A Developer ID build that is not notarized is refused by other Macs: name the notarytool keychain profile.');
  checkSigningSetup(identity, profile);
}

// 1. Stage: the shell, and the node with only what it needs to run.
rmSync(build, { recursive: true, force: true });
mkdirSync(join(staged, 'node'), { recursive: true });
cpSync(join(desktop, 'main.mjs'), join(staged, 'main.mjs'));
cpSync(join(desktop, 'mark.mjs'), join(staged, 'mark.mjs'));
writeFileSync(join(staged, 'package.json'), JSON.stringify({ name: self.name, productName: self.productName, version: node.version, description: self.description, license: self.license, type: 'module', main: 'main.mjs' }, null, 2) + '\n');
for (const name of ['dist', 'ui', 'protocol', 'package.json', 'package-lock.json', 'LICENSE']) cpSync(join(nodeRepo, name), join(staged, 'node', name), { recursive: true });
run('npm', ['ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'], join(staged, 'node'));

// 2. The icon, drawn rather than stored.
let icon;
if (process.platform === 'darwin') {
  const iconset = join(build, 'icon.iconset');
  mkdirSync(iconset, { recursive: true });
  for (const size of [16, 32, 128, 256, 512]) {
    writeFileSync(join(iconset, `icon_${size}x${size}.png`), appIcon(size));
    writeFileSync(join(iconset, `icon_${size}x${size}@2x.png`), appIcon(size * 2));
  }
  run('iconutil', ['-c', 'icns', iconset, '-o', join(build, 'icon.icns')]);
  icon = join(build, 'icon.icns');
}

// 3. Package for this machine's platform and architecture.
const [appDir] = await packager({
  dir: staged,
  out: join(build, 'out'),
  name: self.productName,
  appBundleId: 'net.painetwork.node',
  appVersion: node.version,
  appCategoryType: 'public.app-category.productivity',
  appCopyright: 'PAI contributors. Apache-2.0.',
  electronVersion,
  asar: false,
  prune: false,
  overwrite: true,
  icon,
  quiet: true,
});

// 4. On a Mac: sign, and with a Developer ID also notarize, staple and make a disk image (scripts/sign.mjs).
if (process.platform === 'darwin') {
  const bundle = join(appDir, `${self.productName}.app`);
  const stem = join(build, 'out', `${self.productName}-${node.version}-mac-${process.arch}`);
  const real = join(desktop, 'entitlements.mac.plist');
  const log = (line) => console.log(`sign: ${line}`);
  if (identity === '-') {
    signApp(bundle, { identity, entitlements: adHocEntitlements(readFileSync(real, 'utf8'), build), log });
    zipApp(bundle, `${stem}.zip`);
    console.log(`\nBuilt ${bundle}\nSigned ad hoc: it runs on this Mac only. For a build other Macs open, set PAI_SIGN_IDENTITY and PAI_NOTARY_PROFILE (see the README).`);
  } else {
    signApp(bundle, { identity, entitlements: real, log });
    // The app is notarized as a zip and the ticket stapled to it. The zip and the disk image people
    // download are made after that, so the app inside them carries its ticket and opens offline.
    const upload = `${stem}.notarize.zip`;
    zipApp(bundle, upload);
    notarize(upload, profile, log);
    rmSync(upload, { force: true });
    staple(bundle);
    zipApp(bundle, `${stem}.zip`);
    makeDmg(bundle, `${stem}.dmg`, self.productName);
    run('codesign', ['--force', '--sign', identity, '--timestamp', `${stem}.dmg`]);
    notarize(`${stem}.dmg`, profile, log);
    staple(`${stem}.dmg`);
    console.log(`\nBuilt ${bundle}\n      ${stem}.zip\n      ${stem}.dmg\nSigned, notarized and stapled. Check them with: npm run check-download`);
  }
} else {
  console.log(`\nBuilt ${appDir}`);
}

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

// 4. On a Mac: an ad-hoc signature, which Apple silicon needs to run the app at all, and a zip.
//    This is not a Developer ID signature: another Mac will refuse the app until it is signed and notarized.
if (process.platform === 'darwin') {
  const bundle = join(appDir, `${self.productName}.app`);
  run('codesign', ['--force', '--deep', '--sign', '-', bundle]);
  run('codesign', ['--verify', '--deep', '--strict', bundle]);
  run('ditto', ['-c', '-k', '--keepParent', bundle, join(build, 'out', `${self.productName}-${node.version}-mac-${process.arch}.zip`)]);
  console.log(`\nBuilt ${bundle}`);
} else {
  console.log(`\nBuilt ${appDir}`);
}

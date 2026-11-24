// PAI as a desktop app: the home node's interface in a window, a menu bar item that shows what
// waits for the owner, and a notification when something new does.
//
// The app adds no logic of its own. It starts the same interface server as `pai-node ui`
// (loopback only, per-start token) and shows it in a window whose page gets no Node access.
// It is also the Node runtime for the MCP server: the launch configuration an assistant gets
// points at this app's own binary, so the owner installs nothing else.
import { app, BrowserWindow, dialog, Menu, nativeImage, Notification, session, Tray } from 'electron';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BOX, inMark } from './mark.mjs';

// The node's files: next to this file in a packaged app, one folder up in the repository.
const nodeRoot = existsSync(fileURLToPath(new URL('./node/dist/ui.js', import.meta.url))) ? new URL('./node/', import.meta.url) : new URL('../', import.meta.url);
const { startUi } = await import(new URL('dist/ui.js', nodeRoot).href);
const { resolveHome } = await import(new URL('dist/keystore.js', nodeRoot).href);
const { NODE_VERSION } = await import(new URL('dist/server.js', nodeRoot).href);

/**
 * For tests: set PAI_DESKTOP_SELFTEST to a folder and the app starts with its window hidden, runs
 * for PAI_DESKTOP_SELFTEST_MS (default 1500), writes what it shows there (window.png, result.json)
 * and quits. It then counts the notifications it would show instead of showing them.
 */
const selfTest = process.env.PAI_DESKTOP_SELFTEST;
const POLL_MS = selfTest ? 400 : 8000;

const WORDS = {
  en: {
    open: 'Open PAI',
    waiting: (n) => `${n} waiting for you`,
    nothing: 'Nothing is waiting',
    login: 'Open at login',
    quit: 'Quit PAI',
    notifyTitle: 'PAI',
    notifyBody: 'Something needs your yes or no.',
    leaveTitle: 'Your recovery key is still on screen',
    leaveDetail: 'It is shown only once. If you leave now without writing it down, it cannot be shown again.',
    stay: 'Stay',
    leave: 'Leave anyway',
    moveTitle: 'Move PAI to your Applications folder?',
    moveDetail: 'Your AI assistants start the node through this app, at the place it is in now. If the app moves later, they lose it.',
    move: 'Move to Applications',
    notNow: 'Not now',
    failed: 'PAI could not start',
  },
  zh: {
    open: '打开 PAI',
    waiting: (n) => `${n} 项等你确认`,
    nothing: '没有等待处理的事项',
    login: '登录时打开',
    quit: '退出 PAI',
    notifyTitle: 'PAI',
    notifyBody: '有事项需要你点头或拒绝。',
    leaveTitle: '恢复密钥还显示在屏幕上',
    leaveDetail: '它只显示一次。现在离开而没有抄下来，就再也看不到了。',
    stay: '留下',
    leave: '仍然离开',
    moveTitle: '把 PAI 移到“应用程序”文件夹？',
    moveDetail: 'AI 助手通过这个应用启动节点，记住的是它现在的位置。以后再移动，助手就找不到它了。',
    move: '移到“应用程序”',
    notNow: '暂时不',
    failed: 'PAI 无法启动',
  },
};

let ui;
let win;
let tray;
let words = WORDS.en;
let quitting = false;
let waiting = -1;
let notified = 0;

/** The menu bar item, drawn here so the app ships no image files: the PAI mark as a template image. */
function trayImage() {
  const scale = 2;
  const size = 18 * scale;
  const pixels = Buffer.alloc(size * size * 4);
  const centre = (size - 1) / 2;
  const samples = 4;
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      let covered = 0;
      for (let sy = 0; sy < samples; sy += 1) {
        for (let sx = 0; sx < samples; sx += 1) {
          // The mark's box fills 17 of the item's 18 points.
          const perUnit = (17 * scale) / BOX;
          if (inMark((x + (sx + 0.5) / samples - 0.5 - centre) / perUnit, (y + (sy + 0.5) / samples - 0.5 - centre) / perUnit)) covered += 1;
        }
      }
      pixels[(y * size + x) * 4 + 3] = Math.round((covered / (samples * samples)) * 255);
    }
  }
  const image = nativeImage.createFromBitmap(pixels, { width: size, height: size, scaleFactor: scale });
  image.setTemplateImage(true);
  return image;
}

function showWindow(hash) {
  if (!win) return;
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
  if (hash) win.webContents.executeJavaScript(`location.hash = ${JSON.stringify(hash)}`).catch(() => undefined);
}

function createWindow() {
  win = new BrowserWindow({
    width: 1180,
    height: 800,
    minWidth: 420,
    minHeight: 520,
    title: 'PAI',
    backgroundColor: '#000000',
    show: false,
    // The page is the node's own interface, but it shows text that assistants wrote: it gets no Node access at all.
    webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true, spellcheck: false, devTools: !app.isPackaged },
  });
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  const stayHere = (event, url) => {
    let origin;
    try { origin = new URL(url).origin; } catch { origin = ''; }
    if (origin !== ui.origin) event.preventDefault();
  };
  win.webContents.on('will-navigate', stayHere);
  win.webContents.on('will-redirect', stayHere);
  // The page asks before it is left while the recovery key is on screen. A window gives no prompt for that by itself.
  win.webContents.on('will-prevent-unload', (event) => {
    const choice = dialog.showMessageBoxSync(win, { type: 'warning', buttons: [words.stay, words.leave], defaultId: 0, cancelId: 0, message: words.leaveTitle, detail: words.leaveDetail });
    if (choice === 1) event.preventDefault();
  });
  // Closing the window keeps the app in the menu bar, so backups and notifications go on.
  win.on('close', (event) => {
    if (quitting) return;
    event.preventDefault();
    win.hide();
  });
  win.once('ready-to-show', () => { if (!selfTest) win.show(); });
  return win.loadURL(ui.url);
}

function trayMenu() {
  const login = app.isPackaged ? app.getLoginItemSettings().openAtLogin : false;
  return Menu.buildFromTemplate([
    { label: waiting > 0 ? words.waiting(waiting) : words.nothing, enabled: waiting > 0, click: () => showWindow('#/review') },
    { type: 'separator' },
    { label: words.open, click: () => showWindow() },
    { label: words.login, type: 'checkbox', checked: login, enabled: app.isPackaged, click: (item) => app.setLoginItemSettings({ openAtLogin: item.checked }) },
    { type: 'separator' },
    { label: words.quit, click: () => app.quit() },
  ]);
}

function createTray() {
  tray = new Tray(trayImage());
  tray.setToolTip('PAI');
  tray.setContextMenu(trayMenu());
}

/** How many items wait for the owner, or undefined while the node is not set up or is locked. */
async function countWaiting() {
  const res = await fetch(`${ui.origin}/api/overview`, { headers: { Authorization: `Bearer ${ui.token}` } });
  if (!res.ok) return undefined;
  const { counts } = await res.json();
  return counts.pending + counts.quarantined + counts.forgets + (counts.device_requests ?? 0);
}

async function poll() {
  let now;
  try { now = await countWaiting(); } catch { return; }
  if (now === undefined || now === waiting) return;
  // Not on the first look after starting: only when something new arrives while the app runs.
  if (waiting >= 0 && now > waiting) {
    notified += 1;
    if (!selfTest && Notification.isSupported()) {
      // No content in the notification: it can appear on a locked screen.
      const note = new Notification({ title: words.notifyTitle, body: words.notifyBody });
      note.on('click', () => showWindow('#/review'));
      note.show();
    }
  }
  waiting = now;
  tray?.setContextMenu(trayMenu());
  if (process.platform === 'darwin') {
    tray?.setTitle(now > 0 ? ` ${now}` : '');
    app.setBadgeCount(now);
  }
}

function appMenu() {
  const template = [
    ...(process.platform === 'darwin' ? [{ role: 'appMenu' }] : []),
    { role: 'editMenu' },
    { label: 'View', submenu: [{ role: 'reload' }, { type: 'separator' }, { role: 'resetZoom' }, { role: 'zoomIn' }, { role: 'zoomOut' }, { type: 'separator' }, { role: 'togglefullscreen' }] },
    { role: 'windowMenu' },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

/** On a Mac, an app run from Downloads may run from a temporary copy, and the path assistants are given would stop working. */
function offerToMove() {
  if (process.platform !== 'darwin' || !app.isPackaged || selfTest || app.isInApplicationsFolder()) return;
  const choice = dialog.showMessageBoxSync({ type: 'question', buttons: [words.move, words.notNow], defaultId: 0, cancelId: 1, message: words.moveTitle, detail: words.moveDetail });
  if (choice === 0) {
    try { app.moveToApplicationsFolder(); } catch { /* the owner can move it by hand */ }
  }
}

async function runSelfTest() {
  mkdirSync(selfTest, { recursive: true });
  writeFileSync(join(selfTest, 'started'), '');
  await new Promise((done) => setTimeout(done, Number(process.env.PAI_DESKTOP_SELFTEST_MS) || 1500));
  const image = await win.webContents.capturePage();
  writeFileSync(join(selfTest, 'window.png'), image.toPNG());
  writeFileSync(join(selfTest, 'tray.png'), trayImage().toPNG({ scaleFactor: 2 }));
  const page = await win.webContents.executeJavaScript('({ title: document.title, heading: document.querySelector("h1")?.textContent ?? null, lang: document.documentElement.lang, node: typeof process, tokenInAddress: location.href.includes("token=") })');
  const state = await (await fetch(`${ui.origin}/api/state`, { headers: { Authorization: `Bearer ${ui.token}` } })).json();
  writeFileSync(join(selfTest, 'result.json'), JSON.stringify({ page, state: state.state, home: state.home, version: state.version, origin: ui.origin, tray: Boolean(tray), trayTitle: tray?.getTitle?.() ?? null, waiting, notified, packaged: app.isPackaged, command: serverCommand() }, null, 2));
  app.quit();
}

function serverCommand() {
  return { command: process.execPath, args: [fileURLToPath(new URL('dist/cli.js', nodeRoot)), 'serve'], env: { ELECTRON_RUN_AS_NODE: '1' } };
}

// A test run keeps its own profile folder. Otherwise it would share the single-instance lock with the
// owner's running app, and a second instance that cannot take the lock never becomes ready.
if (selfTest) app.setPath('userData', join(selfTest, 'user-data'));

if (!app.requestSingleInstanceLock() && !selfTest) {
  app.quit();
} else {
  app.on('second-instance', () => showWindow());
  app.on('activate', () => showWindow());
  app.on('before-quit', () => { quitting = true; });
  app.on('window-all-closed', () => { /* the app lives in the menu bar */ });
  app.on('will-quit', () => { void ui?.close(); });

  app.whenReady().then(async () => {
    words = app.getLocale().toLowerCase().startsWith('zh') ? WORDS.zh : WORDS.en;
    offerToMove();
    // The page needs nothing from the system except copying a key to the clipboard.
    const allowed = (permission) => permission === 'clipboard-sanitized-write';
    session.defaultSession.setPermissionRequestHandler((_contents, permission, callback) => callback(allowed(permission)));
    session.defaultSession.setPermissionCheckHandler((_contents, permission) => allowed(permission));
    ui = await startUi({ home: resolveHome(), port: 0, serverCommand: serverCommand(), version: NODE_VERSION, log: (line) => console.error(`pai: ${line}`) });
    appMenu();
    createTray();
    await createWindow();
    await poll();
    setInterval(poll, POLL_MS);
    if (selfTest) await runSelfTest();
  }).catch((e) => {
    console.error(e);
    dialog.showErrorBox(words.failed, e instanceof Error ? e.message : String(e));
    app.exit(1);
  });
}

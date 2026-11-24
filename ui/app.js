// The owner's interface. Plain modules, no build step and no dependencies.
//
// Memory content is text an assistant chose, so it is only ever put into the page as text:
// every element here is built with h(), which never parses HTML.
import { STRINGS } from './i18n.js';

// ---- language ---------------------------------------------------------------------------

const LANG_KEY = 'pai-node-lang';
const TOKEN_KEY = 'pai-node-token';

function stored(storage, key) {
  try { return storage.getItem(key); } catch { return null; }
}
function store(storage, key, value) {
  try { storage.setItem(key, value); } catch { /* private window: the page works without it */ }
}

let lang = stored(localStorage, LANG_KEY) ?? ((navigator.language ?? 'en').toLowerCase().startsWith('zh') ? 'zh' : 'en');
if (!STRINGS[lang]) lang = 'en';

function t(key, vars = {}) {
  const text = STRINGS[lang][key] ?? STRINGS.en[key] ?? key;
  return text.replace(/\{(\w+)\}/g, (_, name) => (vars[name] ?? ''));
}
/** A label for a code the node uses, or the code itself if the interface has no word for it. */
function label(prefix, code) {
  const key = `${prefix}.${code}`;
  return STRINGS[lang][key] ?? STRINGS.en[key] ?? code;
}

// ---- the session token --------------------------------------------------------------------

let token = null;
{
  const found = location.hash.match(/token=([A-Za-z0-9_-]+)/);
  if (found) {
    token = found[1];
    store(sessionStorage, TOKEN_KEY, token);
    // Out of the address bar and the browser history.
    history.replaceState(null, '', location.pathname);
  } else {
    token = stored(sessionStorage, TOKEN_KEY);
  }
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: { Authorization: `Bearer ${token}`, ...(method === 'POST' && { 'Content-Type': 'application/json' }) },
    ...(method === 'POST' && { body: JSON.stringify(body ?? {}) }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const error = new Error(data.error?.message ?? `The node answered ${res.status}.`);
    error.code = data.error?.code;
    error.status = res.status;
    throw error;
  }
  return data;
}
const get = (path) => api('GET', path);
const post = (path, body) => api('POST', path, body);

// ---- building the page --------------------------------------------------------------------

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(props ?? {})) {
    if (name === 'spellcheck') { el.spellcheck = value; continue; }
    if (value === undefined || value === null || value === false) continue;
    if (name === 'class') el.className = value;
    else if (name.startsWith('on')) el.addEventListener(name.slice(2), value);
    else if (['value', 'checked', 'disabled', 'selected', 'type', 'placeholder', 'name', 'id', 'rows', 'autocomplete', 'required', 'href', 'title'].includes(name)) el[name] = value;
    else el.setAttribute(name, value === true ? '' : String(value));
  }
  return add(el, ...children);
}

/** Appends children as h() does: nothing for a missing one, text for a string. */
function add(parent, ...children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    parent.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return parent;
}

const root = document.getElementById('app');
const locale = () => (lang === 'zh' ? 'zh-CN' : 'en');

function when(iso) {
  if (!iso) return t('common.never');
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' });
}
/** With seconds: backups follow each other within minutes, and the owner has to tell them apart. */
function whenExact(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'medium' });
}
function size(bytes) {
  return bytes < 1024 ? `${bytes} B` : bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1048576).toFixed(1)} MB`;
}
function reasonsText(reasons) {
  return reasons.map((r) => label('reason', r)).join(lang === 'zh' ? '；' : '; ');
}
function slot(m) {
  return m.key !== undefined ? `${m.category}#${m.key}` : m.category;
}
function chip(text, kind) {
  return h('span', { class: `chip ${kind ?? ''}` }, text);
}
function sensitivityChip(level) {
  return chip(label('sens', level), `s-${level}`);
}
function button(text, onclick, kind = '') {
  return h('button', { class: `btn ${kind}`, type: 'button', onclick }, text);
}
function field(labelText, control, hint) {
  return h('label', { class: 'field' }, h('span', { class: 'field-label' }, labelText), control, hint && h('span', { class: 'field-hint' }, hint));
}

let toastTimer;
function toast(message, kind = 'ok') {
  document.querySelector('.toast')?.remove();
  const el = h('div', { class: `toast ${kind}`, role: 'status' }, message);
  // An open dialog is drawn above the page, so a message for it has to live inside it.
  ([...document.querySelectorAll('dialog[open]')].at(-1) ?? document.body).append(el);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.remove(), kind === 'bad' ? 8000 : 3500);
}

/** Runs an action and shows what went wrong, in the node's own words. */
async function attempt(action) {
  try {
    return await action();
  } catch (e) {
    if (e.status === 401) return showBlocked();
    toast(e.message, 'bad');
    return undefined;
  }
}

let openDialogs = 0;
/** A modal dialog. `actions` are buttons; one that returns false keeps the dialog open. */
function dialog({ title, body, actions = [], wide = false, dismissable = true, dismissLabel }) {
  const el = h('dialog', { class: wide ? 'wide' : '' });
  const close = () => { el.close(); };
  el.addEventListener('close', () => {
    openDialogs -= 1;
    // A message shown while the dialog was closing outlives it.
    const message = el.querySelector('.toast');
    if (message) ([...document.querySelectorAll('dialog[open]')].at(-1) ?? document.body).append(message);
    el.remove();
  });
  el.addEventListener('cancel', (event) => { if (!dismissable) event.preventDefault(); });
  const buttons = actions.map((a) => button(a.label, async (event) => {
    const target = event.currentTarget;
    target.disabled = true;
    try {
      const result = a.run ? await attempt(a.run) : true;
      if (result !== false && result !== undefined) close();
    } finally {
      target.disabled = false;
    }
  }, a.kind ?? ''));
  el.append(
    h('h2', {}, title),
    h('div', { class: 'dialog-body' }, body),
    h('div', { class: 'dialog-actions' }, dismissable && button(dismissLabel ?? t('common.cancel'), close, 'ghost'), buttons),
  );
  document.body.append(el);
  openDialogs += 1;
  el.showModal();
  return { close, el };
}

function ask({ title, text, confirm, danger = false }) {
  return new Promise((resolve) => {
    let answered = false;
    const d = dialog({
      title,
      body: h('p', {}, text),
      actions: [{ label: confirm, kind: danger ? 'danger' : 'primary', run: () => { answered = true; resolve(true); return true; } }],
    });
    d.el.addEventListener('close', () => { if (!answered) resolve(false); });
  });
}

function copyButton(text) {
  const b = button(t('common.copy'), async () => {
    try {
      await navigator.clipboard.writeText(text);
      b.textContent = t('common.copied');
      setTimeout(() => { b.textContent = t('common.copy'); }, 1500);
    } catch {
      toast('Copy failed. Select the text and copy it yourself.', 'bad');
    }
  }, 'small');
  return b;
}

function empty(title, text, action) {
  return h('div', { class: 'empty' }, h('h3', {}, title), h('p', {}, text), action);
}

function memoryBlock(m, extra = []) {
  return h('div', { class: 'mem' },
    h('p', { class: 'mem-content' }, m.content),
    h('div', { class: 'mem-meta' },
      h('code', {}, slot(m)),
      sensitivityChip(m.sensitivity),
      h('span', {}, t('common.from', { name: m.source.name })),
      h('span', {}, when(m.updated_at)),
      m.confirmed && chip(t('common.confirmed'), 'ok'),
      extra,
    ),
  );
}

// ---- state ------------------------------------------------------------------------------

let nodeState = null;
let meta = null;
let lastCounts = '';
let pollTimer;

const ROUTES = ['overview', 'review', 'memories', 'agents', 'devices', 'activity', 'backups'];
function route() {
  const name = location.hash.replace(/^#\/?/, '');
  return ROUTES.includes(name) ? name : 'overview';
}
function go(name) {
  if (route() === name) renderView();
  else location.hash = `#/${name}`;
}

// ---- screens outside the app --------------------------------------------------------------

/** How to draw the current screen again, so switching language does not lose what it shows. */
let redraw = null;

function standalone(...children) {
  clearInterval(pollTimer);
  root.replaceChildren(h('div', { class: 'standalone' },
    h('div', { class: 'brand' }, h('img', { class: 'brand-logo', src: '/mark.svg', alt: '', width: '22', height: '22' }), h('span', { class: 'brand-mark' }, 'PAI'), h('span', { class: 'brand-sub' }, t('brand.sub'))),
    children,
    h('button', { class: 'lang', type: 'button', onclick: switchLanguage }, t('lang.switch')),
  ));
}

function showBlocked() {
  redraw = showBlocked;
  standalone(h('h1', {}, t('blocked.title')), h('p', { class: 'lead' }, t('blocked.text')));
  return undefined;
}

function keyStoreControls(state) {
  const options = [
    ...(state.platform === 'darwin' ? [['keychain', t('setup.keystore.keychain')]] : []),
    ['file', t('setup.keystore.file')],
    ['passphrase', t('setup.keystore.passphrase')],
  ];
  let kind = state.default_key_store;
  const pass1 = h('input', { type: 'password', autocomplete: 'new-password' });
  const pass2 = h('input', { type: 'password', autocomplete: 'new-password' });
  const passBox = h('div', { class: 'stack hidden' },
    field(t('setup.passphrase'), pass1),
    field(t('setup.passphrase.again'), pass2),
    h('p', { class: 'note' }, t('setup.passphrase.note')),
  );
  const radios = options.map(([value, text]) => h('label', { class: 'radio' },
    h('input', { type: 'radio', name: 'key-store', value, checked: value === kind, onchange: () => { kind = value; passBox.classList.toggle('hidden', kind !== 'passphrase'); } }),
    h('span', {}, text),
  ));
  return {
    el: h('details', { class: 'advanced' }, h('summary', {}, t('setup.keystore')), h('div', { class: 'stack' }, radios, passBox)),
    read() {
      if (kind !== 'passphrase') return { key_store: kind };
      if (!pass1.value || pass1.value !== pass2.value) throw new Error(t('setup.passphrase.mismatch'));
      return { key_store: kind, passphrase: pass1.value };
    },
  };
}

function showSetup() {
  redraw = showSetup;
  const keys = keyStoreControls(nodeState);
  const create = button(t('setup.create'), () => attempt(async () => {
    const body = keys.read();
    create.disabled = true;
    create.textContent = t('setup.creating');
    try {
      const made = await post('/api/setup', body);
      showRecoveryKey(made.recovery_key);
    } finally {
      create.disabled = false;
      create.textContent = t('setup.create');
    }
  }), 'primary big');
  standalone(
    h('h1', {}, t('setup.title')),
    h('p', { class: 'lead' }, t('setup.lead')),
    h('p', { class: 'note' }, t('setup.home', { home: nodeState.home })),
    keys.el,
    h('div', { class: 'row' }, create, button(t('setup.restore'), showRestore, 'big')),
  );
}

/** What the owner typed, as the recovery key's alphabet reads it (spec 7.1). */
function normalizeGroup(text) {
  return text.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
}

function showRecoveryKey(recoveryKey) {
  const groups = recoveryKey.split('-');
  // The key cannot be shown a second time: warn before the page is closed or reloaded.
  const warn = (event) => { event.preventDefault(); };
  window.addEventListener('beforeunload', warn);
  const display = () => {
    redraw = display;
    standalone(
      h('h1', {}, t('key.title')),
      h('p', { class: 'lead' }, t('key.lead')),
      h('div', { class: 'recovery-key', translate: 'no' }, groups.map((g) => h('span', {}, g))),
      h('ul', { class: 'points' }, h('li', {}, t('key.point1')), h('li', {}, t('key.point2')), h('li', {}, t('key.point3'))),
      h('div', { class: 'row' }, button(t('key.done'), () => check(Math.floor(Math.random() * 4), 4 + Math.floor(Math.random() * 4)), 'primary big')),
    );
  };
  const check = (first, second) => {
    redraw = () => check(first, second);
    const inputs = [first, second].map(() => h('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: false, maxlength: 8 }));
    const finish = button(t('key.check.ok'), () => {
      const right = [first, second].every((index, i) => normalizeGroup(inputs[i].value) === groups[index]);
      if (!right) return toast(t('key.check.wrong'), 'bad');
      groups.fill('');
      window.removeEventListener('beforeunload', warn);
      return start();
    }, 'primary big');
    standalone(
      h('h1', {}, t('key.check.title')),
      h('p', { class: 'lead' }, t('key.check.lead')),
      h('div', { class: 'row' }, field(t('key.check.group', { n: first + 1 }), inputs[0]), field(t('key.check.group', { n: second + 1 }), inputs[1])),
      h('div', { class: 'row' }, finish, button(t('key.check.show'), display, 'big')),
    );
    inputs[0].focus();
  };
  display();
}

/**
 * Restoring is two steps (spec 10.3). First the node works out a plan from the folder, the
 * recovery key and the choices made here, and the owner reads it: which backup, what newer
 * backups make it forget or remove, which devices come back. Only then is it applied, and only
 * if the backups still give the plan that was shown.
 */
function showRestore() {
  redraw = showRestore;
  const keys = keyStoreControls(nodeState);
  const path = h('input', { type: 'text', placeholder: '~/Documents/pai-backups', spellcheck: false });
  const key = h('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: false, placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX' });
  const found = h('div', { class: 'stack' });
  const rest = h('div', { class: 'stack hidden' });
  const review = h('div', { class: 'stack' });
  // The owner's choices. Each change asks the node for the plan again.
  const choices = { backup: undefined, exclude: new Set(), stolen: false, keep: new Set(), remove: new Set(), acceptUnreadable: false };
  const body = () => ({
    path: path.value, recovery_key: key.value, backup: choices.backup, exclude: [...choices.exclude], stolen: choices.stolen,
    keep: [...choices.keep], remove_devices: [...choices.remove],
  });
  const check = (checked, onchange, text, hint) => h('label', { class: 'radio' },
    h('input', { type: 'checkbox', checked, onchange: (event) => onchange(event.currentTarget.checked) }),
    h('span', {}, text, hint && h('span', { class: 'field-hint' }, ' ', hint)),
  );
  const deviceLine = (d) => `${d.name} · ${d.maker} ${d.model}`;
  const toggle = (set, id, on) => { if (on) set.add(id); else set.delete(id); };

  const scan = () => attempt(async () => {
    const result = await post('/api/restore/scan', { path: path.value });
    review.replaceChildren();
    // add() leaves out what is absent; replaceChildren alone would print a missing part as the word "false".
    found.replaceChildren();
    add(found,
      result.backups.length === 0
        ? h('p', { class: 'note' }, t('restore.none'))
        : h('p', { class: 'note' }, t('restore.found', { n: result.backups.length, when: when(result.backups[0].created_at) })),
      result.old_format.length > 0 && h('p', { class: 'warn-text' }, t('restore.old_format', { n: result.old_format.length })),
    );
    rest.classList.toggle('hidden', result.backups.length === 0);
  });

  const plan = () => attempt(async () => {
    const { plan: p } = await post('/api/restore/plan', body());
    const replan = () => plan();
    const restore = button(t('restore.go'), () => attempt(async () => {
      if (p.unreadable.length > 0 && !choices.acceptUnreadable) throw new Error(t('restore.unreadable.confirm.needed'));
      const done = await post('/api/restore', { ...body(), token: p.token, accept_unreadable: choices.acceptUnreadable, ...keys.read() });
      redraw = null;
      standalone(
        h('h1', {}, t('restore.done.title')),
        h('p', { class: 'lead' }, t('restore.done.summary', { ...done.summary, when: when(done.created_at) })),
        done.agents.length > 0 && h('p', {}, t('restore.done.agents')),
        done.link.reconnected > 0 && h('p', {}, t('restore.done.devices', { n: done.link.reconnected })),
        done.link.unpaired > 0 && h('p', {}, t('restore.done.unpaired', { n: done.link.unpaired })),
        done.pair_again.length > 0 && h('p', {}, t('restore.done.pair_again', { n: done.pair_again.length })),
        h('p', {}, t('restore.done.backup')),
        h('div', { class: 'row' }, button(t('common.continue'), start, 'primary big')),
      );
    }), 'primary big');

    const backups = [...p.backups].reverse().map((b) => h('div', { class: 'stack' },
      h('label', { class: 'radio' },
        h('input', { type: 'radio', name: 'backup', checked: b.role === 'chosen', disabled: b.role === 'excluded', onchange: () => { choices.backup = b.path; choices.keep.clear(); replan(); } }),
        h('span', {}, `${whenExact(b.created_at)} · ${size(b.bytes)}`,
          b.under_stolen_certificate && h('span', { class: 'warn-text' }, ` · ${t('restore.plan.stolen_cert')}`),
          b.readable === false && h('span', { class: 'bad-text' }, ` · ${t('restore.plan.unreadable')}`),
          b.role === 'newer' && h('span', { class: 'field-hint' }, ` · ${t('restore.plan.newer')}`)),
      ),
      b.role !== 'chosen' && check(b.role === 'excluded', (on) => { toggle(choices.exclude, b.path, on); choices.keep.clear(); replan(); }, t('restore.plan.exclude')),
    ));
    const carried = p.carry_over.map((c) => h('div', { class: 'stack' },
      h('p', {}, `${label('restore.action', `${c.kind}.${c.action}`)}: ${c.label}`, c.detail && h('span', { class: 'field-hint' }, ` · ${c.detail}`)),
      c.optional && check(c.kept, (on) => { toggle(choices.keep, c.id, on); replan(); }, t('restore.plan.keep'), t('restore.plan.keep.hint')),
    ));
    review.replaceChildren();
    add(review,
      h('h2', {}, t('restore.plan.title')),
      h('p', { class: 'lead' }, t('restore.plan.chosen', { when: whenExact(p.chosen.created_at) })),
      p.newest.path !== p.chosen.path && h('p', { class: 'warn-text' }, t('restore.plan.not_newest', { when: whenExact(p.newest.created_at) })),
      h('p', { class: 'note' }, t('restore.plan.lost', { when: whenExact(p.newest.created_at) })),
      field(t('restore.pick'), h('div', { class: 'stack' }, backups)),
      p.ignored.length > 0 && h('p', { class: 'note' }, t('restore.plan.ignored', { n: p.ignored.length })),
      check(choices.stolen, (on) => { choices.stolen = on; choices.backup = undefined; choices.keep.clear(); replan(); }, t('restore.plan.stolen'), t('restore.plan.stolen.hint')),
      p.stolen && !p.stolen.earlier_certificate && h('p', { class: 'warn-text' }, t('restore.plan.stolen.nothing_earlier')),
      p.unreadable.length > 0 && h('div', { class: 'stack' },
        h('p', { class: 'bad-text' }, t('restore.unreadable', { n: p.unreadable.length })),
        check(choices.acceptUnreadable, (on) => { choices.acceptUnreadable = on; }, t('restore.unreadable.confirm')),
      ),
      carried.length > 0 && h('div', { class: 'stack' }, h('h3', {}, t('restore.plan.carry')), h('p', { class: 'note' }, t('restore.plan.carry.hint')), carried),
      (p.devices.reconnect.length > 0 || p.devices.unpair.length > 0) && h('div', { class: 'stack' },
        h('h3', {}, t('restore.plan.devices')),
        h('p', { class: 'note' }, t('restore.plan.devices.hint')),
        p.devices.reconnect.map((d) => check(true, (on) => { toggle(choices.remove, d.id, !on); replan(); }, deviceLine(d),
          t('restore.plan.device.facts', { paired: when(d.paired_at), heard: d.last_heard_at ? when(d.last_heard_at) : t('restore.plan.device.unknown') }))),
        p.devices.unpair.map((d) => d.reason === 'removed_by_owner'
          ? check(false, (on) => { toggle(choices.remove, d.id, !on); replan(); }, deviceLine(d), t('restore.plan.device.unpair'))
          : h('p', {}, deviceLine(d), h('span', { class: 'field-hint' }, ` · ${t('restore.plan.device.unpair')}`))),
      ),
      p.devices.pair_again.length > 0 && h('div', { class: 'stack' }, h('h3', {}, t('restore.plan.pair_again')), p.devices.pair_again.map((d) => h('p', {}, deviceLine(d)))),
      p.devices.flagged.length > 0 && h('div', { class: 'stack' }, h('h3', { class: 'warn-text' }, t('restore.plan.flagged')), p.devices.flagged.map((f) => h('p', {}, `${f.name}: ${f.reason}`))),
      h('p', { class: 'note' }, t('restore.plan.counts', p.counts)),
      keys.el,
      h('div', { class: 'row' }, restore),
    );
  });

  rest.append(field(t('restore.key'), key, t('restore.key.hint')), h('div', { class: 'row' }, button(t('restore.review'), () => { choices.backup = undefined; choices.exclude.clear(); choices.keep.clear(); choices.remove.clear(); plan(); }, 'primary')));
  standalone(
    h('h1', {}, t('restore.title')),
    h('p', { class: 'lead' }, t('restore.lead')),
    h('div', { class: 'row end' }, field(t('restore.path'), path), button(t('restore.scan'), scan)),
    found,
    rest,
    review,
    h('div', { class: 'row' }, button(t('common.back'), showSetup, 'ghost')),
  );
}

function showLocked() {
  redraw = showLocked;
  const needsPassphrase = nodeState.key_store === 'passphrase';
  const pass = h('input', { type: 'password', autocomplete: 'current-password' });
  const unlock = () => attempt(async () => {
    await post('/api/unlock', { passphrase: pass.value });
    await start();
  });
  pass.addEventListener('keydown', (event) => { if (event.key === 'Enter') unlock(); });
  standalone(
    h('h1', {}, t('locked.title')),
    h('p', { class: 'lead' }, nodeState.message),
    needsPassphrase
      ? [field(t('locked.passphrase'), pass), h('div', { class: 'row' }, button(t('locked.unlock'), unlock, 'primary big'))]
      : h('div', { class: 'row' }, button(t('common.retry'), start, 'primary big')),
  );
}

// ---- the app shell --------------------------------------------------------------------------

function renderShell() {
  redraw = null;
  document.querySelector('.toast')?.remove();
  const nav = ROUTES.map((name) => h('a', { class: 'nav-link', href: `#/${name}`, 'data-route': name },
    h('span', {}, t(`nav.${name}`)),
    name === 'review' && h('span', { class: 'badge hidden', id: 'review-badge' }),
    name === 'devices' && h('span', { class: 'badge hidden', id: 'devices-badge' }),
  ));
  root.replaceChildren(h('div', { class: 'shell' },
    h('aside', { class: 'side' },
      h('div', { class: 'brand' }, h('img', { class: 'brand-logo', src: '/mark.svg', alt: '', width: '22', height: '22' }), h('span', { class: 'brand-mark' }, 'PAI'), h('span', { class: 'brand-sub' }, t('brand.sub'))),
      h('nav', {}, nav),
      h('div', { class: 'side-foot' },
        h('p', {}, t('nav.local')),
        h('button', { class: 'lang', type: 'button', onclick: switchLanguage }, t('lang.switch')),
      ),
    ),
    h('main', {},
      // A node that another node has replaced says so on every page (spec 10.3).
      nodeState?.moved && h('article', { class: 'card risky', id: 'moved' }, h('h2', {}, t('moved.title')), h('p', {}, t('moved.text')), h('p', { class: 'dim' }, t('moved.when', { when: when(nodeState.moved.noticed_at) }))),
      h('div', { id: 'view' }),
    ),
  ));
}

function setBadge(counts) {
  const badge = document.getElementById('review-badge');
  if (!badge) return;
  const waiting = counts.pending + counts.quarantined + counts.forgets;
  badge.textContent = String(waiting);
  badge.classList.toggle('hidden', waiting === 0);
  // A device asking to be paired also waits for the owner.
  const requests = counts.device_requests ?? 0;
  const devices = document.getElementById('devices-badge');
  if (devices) {
    devices.textContent = String(requests);
    devices.classList.toggle('hidden', requests === 0);
  }
}

let rendering = 0;
async function renderView() {
  const name = route();
  for (const link of document.querySelectorAll('.nav-link')) link.classList.toggle('active', link.dataset.route === name);
  const view = document.getElementById('view');
  if (!view) return;
  const turn = ++rendering;
  const page = h('div', { class: 'page' });
  const built = await attempt(() => VIEWS[name](page));
  // A newer navigation started while this one was loading.
  if (turn !== rendering || built === undefined) return;
  view.replaceChildren(page);
}

async function poll() {
  if (document.hidden || openDialogs > 0) return;
  try {
    const overview = await get('/api/overview');
    // The node found, while this page was open, that it has been replaced: draw everything again, with the notice.
    if (overview.moved && !nodeState.moved) return void start();
    setBadge(overview.counts);
    const counts = JSON.stringify(overview.counts);
    // Something changed on the node, for example an assistant proposed a memory: show it.
    if (lastCounts && counts !== lastCounts && ['overview', 'review', 'devices'].includes(route())) renderView();
    lastCounts = counts;
  } catch (e) {
    if (e.status === 401) showBlocked();
  }
}

function switchLanguage() {
  lang = lang === 'zh' ? 'en' : 'zh';
  store(localStorage, LANG_KEY, lang);
  document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  if (redraw) redraw();
  else start();
}

async function start() {
  document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  if (!token) return showBlocked();
  try {
    nodeState = await get('/api/state');
  } catch (e) {
    if (e.status === 401) return showBlocked();
    standalone(h('h1', {}, 'PAI'), h('p', { class: 'lead' }, e.message), h('div', { class: 'row' }, button(t('common.retry'), start, 'primary big')));
    return undefined;
  }
  if (nodeState.state === 'setup') return showSetup();
  if (nodeState.state === 'locked') return showLocked();
  meta = meta ?? await get('/api/meta');
  renderShell();
  await renderView();
  lastCounts = '';
  await poll();
  clearInterval(pollTimer);
  pollTimer = setInterval(poll, 6000);
  return undefined;
}

window.addEventListener('hashchange', () => { if (document.getElementById('view')) renderView(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden && document.getElementById('view')) poll(); });

// ---- views ------------------------------------------------------------------------------

function who(entry) {
  if (entry.principal === 'user') return t('common.you');
  if (entry.principal === 'node') return t('common.node');
  if (entry.principal === 'anonymous') return t('common.unknown');
  return entry.name ?? entry.principal;
}

function activityTable(entries) {
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, [t('activity.when'), t('activity.who'), t('activity.what'), t('activity.outcome'), t('activity.memories')].map((c) => h('th', {}, c)))),
    h('tbody', {}, entries.map((e) => h('tr', {},
      h('td', { class: 'nowrap' }, when(e.at)),
      h('td', {}, who(e)),
      h('td', {}, h('code', {}, e.action)),
      h('td', {}, e.outcome),
      h('td', { class: 'dim' }, e.memory_ids.length > 0 ? String(e.memory_ids.length) : ''),
    ))),
  ));
}

async function overviewView(page) {
  const [overview, audit] = await Promise.all([get('/api/overview'), get('/api/audit?limit=8')]);
  const c = overview.counts;
  const waiting = c.pending + c.quarantined + c.forgets;
  setBadge(c);
  const stat = (n, text, target) => h('a', { class: 'stat', href: `#/${target}` }, h('span', { class: 'stat-n' }, String(n)), h('span', { class: 'stat-l' }, text));
  const steps = [];
  if (waiting > 0) steps.push([t('overview.next.review.title', { n: waiting }), t('overview.next.review.text'), t('overview.next.review.go'), 'review', 'warn']);
  if (!overview.backup.dir) steps.push([t('overview.next.backup.title'), t('overview.next.backup.text'), t('overview.next.backup.go'), 'backups', 'bad']);
  if (c.agents === 0) steps.push([t('overview.next.agent.title'), t('overview.next.agent.text'), t('overview.next.agent.go'), 'agents', '']);
  add(page, 
    h('header', { class: 'page-head' },
      h('h1', {}, t('overview.title')),
      h('p', { class: 'lead' }, overview.user_id ? t('overview.identity', { id: overview.user_id }) : t('overview.noidentity')),
    ),
    h('div', { class: 'stats' }, stat(c.accepted, t('overview.memories'), 'memories'), stat(waiting, t('overview.waiting'), 'review'), stat(c.agents, t('overview.agents'), 'agents')),
    steps.length > 0 && h('section', {},
      h('h2', {}, t('overview.next')),
      h('div', { class: 'steps' }, steps.map(([title, text, action, target, kind]) => h('div', { class: `step ${kind}` },
        h('div', {}, h('h3', {}, title), h('p', {}, text)),
        button(action, () => go(target), 'primary'),
      ))),
    ),
    overview.backup.dir && h('p', { class: 'note' }, t('overview.backup.ok', { dir: overview.backup.dir, when: when(overview.backup.last) })),
    h('section', {},
      h('div', { class: 'section-head' }, h('h2', {}, t('overview.recent')), h('a', { href: '#/activity' }, t('overview.recent.all'))),
      audit.entries.length > 0 ? activityTable(audit.entries) : h('p', { class: 'note' }, t('activity.empty')),
    ),
    h('p', { class: 'foot' }, t('overview.version', { version: nodeState.version, protocol: nodeState.protocol.version, commit: nodeState.protocol.commit, home: nodeState.home })),
  );
  return true;
}

async function reviewView(page) {
  const q = await get('/api/queue');
  const act = (path, id, extra) => async () => {
    await attempt(async () => { await post(path, { id, ...extra }); });
    await renderView();
    await poll();
  };
  add(page, h('header', { class: 'page-head' }, h('h1', {}, t('review.title'))));
  if (q.pending.length + q.quarantined.length + q.forgets.length === 0) {
    add(page, empty(t('review.empty.title'), t('review.empty.text')));
    return true;
  }
  if (q.pending.length > 0) {
    add(page, h('section', {},
      h('h2', {}, t('review.pending')),
      h('p', { class: 'note' }, t('review.pending.lead')),
      q.pending.map((item) => h('article', { class: 'card' },
        memoryBlock(item.memory),
        h('p', { class: 'why' }, h('strong', {}, `${t('review.why')}: `), reasonsText(item.reasons)),
        item.suggested_category && h('p', { class: 'why' }, t('review.suggested', { category: item.suggested_category })),
        item.would_replace && h('p', { class: 'why warn-text' }, t('review.replaces', {
          content: item.would_replace.content,
          source: t('common.from', { name: item.would_replace.source.name }),
          confirmed: item.would_replace.confirmed ? t('review.replaces.confirmed') : '',
        })),
        h('div', { class: 'row' },
          item.suggested_category && item.suggested_category !== item.memory.category
            ? [button(t('review.approve.as', { category: item.suggested_category }), act('/api/queue/approve', item.memory.id, { category: item.suggested_category }), 'primary'),
              button(t('review.approve'), act('/api/queue/approve', item.memory.id))]
            : button(t('review.approve'), act('/api/queue/approve', item.memory.id), 'primary'),
          button(t('review.reject'), act('/api/queue/reject', item.memory.id), 'danger'),
        ),
      )),
    ));
  }
  if (q.quarantined.length > 0) {
    add(page, h('section', {},
      h('h2', {}, t('review.quarantine')),
      h('p', { class: 'note' }, t('review.quarantine.lead')),
      q.quarantined.map((item) => h('article', { class: 'card risky' },
        memoryBlock(item.memory),
        h('p', { class: 'why' }, h('strong', {}, `${t('review.why')}: `), reasonsText(item.reasons)),
        h('div', { class: 'row' },
          button(t('review.discard'), act('/api/queue/discard', item.memory.id), 'primary'),
          button(t('review.release'), async () => {
            const yes = await ask({ title: t('review.release.confirm.title'), text: t('review.release.confirm.text', { reasons: reasonsText(item.reasons) }), confirm: t('review.release'), danger: true });
            if (yes) await act('/api/queue/release', item.memory.id)();
          }),
        ),
      )),
    ));
  }
  if (q.forgets.length > 0) {
    add(page, h('section', {},
      h('h2', {}, t('review.forgets')),
      h('p', { class: 'note' }, t('review.forgets.lead')),
      q.forgets.map((f) => h('article', { class: 'card' },
        h('p', { class: 'why' }, t('review.forget.asks', { agent: f.agent })),
        f.memory ? memoryBlock(f.memory) : h('p', { class: 'note' }, t('review.forget.gone')),
        f.reason && h('p', { class: 'why' }, t('review.forget.words', { reason: f.reason })),
        h('div', { class: 'row' },
          button(t('review.forget.approve'), act('/api/queue/forget-approve', f.id), 'danger'),
          button(t('review.forget.reject'), act('/api/queue/forget-reject', f.id), 'primary'),
        ),
      )),
    ));
  }
  return true;
}

function categoryOptions() {
  const all = [];
  for (const c of meta.categories) all.push(c.category, ...c.subcategories);
  return all;
}

function addMemoryDialog() {
  const category = h('input', { type: 'text', list: 'category-list', spellcheck: false, placeholder: 'preference.food' });
  const content = h('textarea', { rows: 3 });
  const key = h('input', { type: 'text', spellcheck: false });
  const value = h('textarea', { rows: 3, class: 'mono', spellcheck: false, placeholder: '{ }' });
  const save = async (force) => {
    let parsed;
    if (value.value.trim()) {
      try { parsed = JSON.parse(value.value); } catch { throw new Error(t('memory.add.value.bad')); }
    }
    const result = await post('/api/memories/add', { category: category.value.trim(), content: content.value.trim(), key: key.value.trim() || undefined, value: parsed, force });
    if (result.status === 'quarantined') {
      const yes = await ask({ title: t('memory.add.quarantined.title'), text: t('memory.add.quarantined.text', { reasons: reasonsText(result.reasons) }), confirm: t('memory.add.force'), danger: true });
      if (yes) await post('/api/queue/release', { id: result.id });
    } else {
      toast(t('memory.add.saved'));
    }
    await renderView();
    await poll();
    return true;
  };
  dialog({
    title: t('memory.add.title'),
    body: h('div', { class: 'stack' },
      h('datalist', { id: 'category-list' }, categoryOptions().map((c) => h('option', { value: c }))),
      field(t('memory.add.content'), content, t('memory.add.content.hint')),
      field(t('memory.add.category'), category, t('memory.add.category.hint')),
      h('details', { class: 'advanced' }, h('summary', {}, t('memory.add.key')),
        h('div', { class: 'stack' }, field(t('memory.add.key'), key, t('memory.add.key.hint')), field(t('memory.add.value'), value))),
    ),
    actions: [{ label: t('memory.add.go'), kind: 'primary', run: () => save(false) }],
  });
  content.focus();
}

async function memoryDialog(id) {
  const data = await get(`/api/memory?id=${encodeURIComponent(id)}`);
  const m = data.memory;
  const rows = [
    [t('memory.category'), h('code', {}, m.category)],
    m.key !== undefined && [t('memory.key'), h('code', {}, m.key)],
    [t('memory.sensitivity'), sensitivityChip(m.sensitivity)],
    [t('memory.status'), `${label('status', m.status)} · ${t('common.version', { n: m.version })}`],
    [t('memory.source'), `${m.source.name} (${m.source.kind})`],
    [t('memory.observed'), when(m.observed_at)],
    [t('memory.created'), when(m.created_at)],
    [t('memory.updated'), when(m.updated_at)],
    m.valid_until && [t('memory.valid_until'), when(m.valid_until)],
    m.confidence !== undefined && [t('memory.confidence'), String(m.confidence)],
    m.lang && [t('memory.lang'), m.lang],
    [t('memory.id'), h('code', {}, m.id)],
  ].filter(Boolean);
  const actions = [];
  if (m.status === 'accepted' && !m.confirmed) actions.push({ label: t('memory.confirm'), run: async () => { await post('/api/memories/confirm', { id: m.id }); await renderView(); return true; } });
  actions.push({
    label: t('memory.forget'),
    kind: 'danger',
    run: async () => {
      const yes = await ask({ title: t('memory.forget.title'), text: t('memory.forget.text', { content: m.content }), confirm: t('memory.forget'), danger: true });
      if (!yes) return false;
      const done = await post('/api/memories/forget', { id: m.id });
      // Forgotten here at once; devices that hold a copy are still being told (the Devices page shows which confirmed).
      toast(done.devices > 0 ? t('memory.forgotten.devices', { n: done.devices }) : t('memory.forgotten'));
      await renderView();
      await poll();
      return true;
    },
  });
  dialog({
    title: t('memory.detail'),
    wide: true,
    dismissLabel: t('common.close'),
    body: h('div', { class: 'stack' },
      h('p', { class: 'mem-content big' }, m.content),
      m.confirmed && h('p', { class: 'note' }, t('memory.confirmed.note')),
      h('dl', { class: 'facts' }, rows.map(([name, v]) => [h('dt', {}, name), h('dd', {}, v)])),
      m.value !== undefined && [h('h3', {}, t('memory.value')), h('pre', { class: 'value' }, JSON.stringify(m.value, null, 2))],
      data.history.length > 1 && [h('h3', {}, t('memory.history')), h('ol', { class: 'history' }, data.history.map((v) => h('li', {},
        h('span', { class: 'dim' }, `${t('common.version', { n: v.version })} · ${label('status', v.status)} · ${when(v.updated_at)} · ${t('common.from', { name: v.source.name })}`),
        h('p', {}, v.content),
      )))],
    ),
    actions,
  });
}

async function memoriesView(page) {
  const data = await get('/api/memories');
  const memories = data.memories.sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at));
  const tops = [...new Set(memories.map((m) => m.category.split('.')[0]))].sort();
  const search = h('input', { type: 'search', placeholder: t('memories.search') });
  const filter = h('select', {}, h('option', { value: '' }, t('memories.all')), tops.map((c) => h('option', { value: c }, c)));
  const list = h('div', { class: 'list' });
  const count = h('p', { class: 'note' });
  const draw = () => {
    const words = search.value.trim().toLowerCase();
    const shown = memories.filter((m) => (!filter.value || m.category.split('.')[0] === filter.value)
      && (!words || `${m.content} ${slot(m)} ${m.source.name}`.toLowerCase().includes(words)));
    count.textContent = t('memories.count', { n: shown.length });
    list.replaceChildren(...(shown.length === 0
      ? [h('p', { class: 'note' }, t('memories.nomatch'))]
      : shown.map((m) => h('button', { class: 'list-row', type: 'button', onclick: () => attempt(() => memoryDialog(m.id)) }, memoryBlock(m)))));
  };
  search.addEventListener('input', draw);
  filter.addEventListener('change', draw);
  add(page, h('header', { class: 'page-head with-action' }, h('h1', {}, t('memories.title')), button(t('memories.add'), addMemoryDialog, 'primary')));
  if (memories.length === 0) {
    add(page, empty(t('memories.empty.title'), t('memories.empty.text')));
  } else {
    draw();
    add(page, h('div', { class: 'toolbar' }, search, filter), count, list);
  }
  // Memories that say they were derived from one that has been forgotten: shown, with the offer to forget them too.
  if (data.derived_from_forgotten.length > 0) {
    add(page, h('article', { class: 'card risky' },
      h('h2', {}, t('memories.derived.title')),
      h('p', { class: 'note' }, t('memories.derived.lead')),
      h('div', { class: 'list' }, data.derived_from_forgotten.map((m) => h('button', { class: 'list-row', type: 'button', onclick: () => attempt(() => memoryDialog(m.id)) }, memoryBlock(m)))),
    ));
  }
  if (data.tombstones > 0) add(page, h('p', { class: 'foot' }, t('memories.tombstones', { n: data.tombstones })));
  return true;
}

function describeGrant(g) {
  return h('div', { class: 'grant-text' },
    h('code', {}, g.category),
    g.actions.map((a) => chip(label('action', a))),
    h('span', { class: 'dim' }, t('agents.grant.reads', { level: label('sens', g.max_sensitivity ?? 'medium') })),
    g.actions.includes('propose') && h('span', { class: 'dim' }, t('agents.grant.auto', { level: label('sens', g.auto_accept_up_to ?? 'medium') })),
    g.expires_at && h('span', { class: 'dim' }, t('agents.grant.expires', { when: when(g.expires_at) })),
  );
}

function keyDialog(name, secret) {
  const config = JSON.stringify(secret.launch, null, 2);
  dialog({
    title: t('agents.key.title', { name }),
    wide: true,
    dismissable: false,
    body: h('div', { class: 'stack' },
      h('p', { class: 'warn-text' }, t('agents.key.once')),
      h('div', { class: 'secret-head' }, h('h3', {}, t('agents.key.config')), copyButton(config)),
      h('pre', { class: 'value', translate: 'no' }, config),
      h('div', { class: 'secret-head' }, h('h3', {}, t('agents.key.label')), copyButton(secret.client_key)),
      h('pre', { class: 'value', translate: 'no' }, secret.client_key),
      h('p', { class: 'note' }, t('agents.key.steps')),
    ),
    actions: [{ label: t('agents.key.done'), kind: 'primary', run: () => true }],
  });
}

function addAgentDialog() {
  const name = h('input', { type: 'text', placeholder: t('agents.new.name.hint') });
  let preset = 'general';
  const summary = h('div', { class: 'grant-list' });
  const draw = () => {
    const grants = meta.presets[preset] ?? [];
    summary.replaceChildren(...(grants.length === 0
      ? [h('p', { class: 'note' }, t('agents.grants.none'))]
      : [h('p', { class: 'note' }, t('agents.new.summary')), ...grants.map((g) => h('div', { class: 'grant' }, describeGrant(g)))]));
  };
  const choices = ['general', 'work', 'none'].map((value) => h('label', { class: 'radio' },
    h('input', { type: 'radio', name: 'preset', value, checked: value === preset, onchange: () => { preset = value; draw(); } }),
    h('span', {}, t(`agents.new.preset.${value}`)),
  ));
  draw();
  dialog({
    title: t('agents.new.title'),
    wide: true,
    body: h('div', { class: 'stack' },
      field(t('agents.new.name'), name),
      field(t('agents.new.preset'), h('div', { class: 'stack' }, choices)),
      summary,
      h('p', { class: 'notice' }, meta.notices.grant),
    ),
    actions: [{
      label: t('agents.new.go'),
      kind: 'primary',
      run: async () => {
        const added = await post('/api/agents/add', { name: name.value, grants: meta.presets[preset] ?? [] });
        await renderView();
        keyDialog(added.agent.name, added);
        return true;
      },
    }],
  });
  name.focus();
}

function addGrantDialog(agent) {
  const category = h('input', { type: 'text', list: 'filter-list', spellcheck: false, placeholder: 'preference.*' });
  const actions = ['read', 'propose', 'forget'].map((a) => ({ name: a, box: h('input', { type: 'checkbox', checked: a !== 'forget' }) }));
  const levels = ['low', 'medium', 'high', 'restricted'];
  const max = h('select', {}, levels.map((l) => h('option', { value: l, selected: l === 'medium' }, label('sens', l))));
  const auto = h('select', {}, ['none', ...levels].map((l) => h('option', { value: l, selected: l === 'medium' }, label('sens', l))));
  const expires = h('input', { type: 'datetime-local' });
  const summary = h('p', { class: 'summary' });
  const warnings = h('div', { class: 'stack' });
  const read = () => ({
    category: category.value.trim(),
    actions: actions.filter((a) => a.box.checked).map((a) => a.name),
    max_sensitivity: max.value,
    auto_accept_up_to: auto.value,
    ...(expires.value && { expires_at: new Date(expires.value).toISOString() }),
  });
  const draw = () => {
    const g = read();
    summary.textContent = g.category && g.actions.length > 0
      ? t('grant.summary', { name: agent.name, actions: g.actions.map((a) => label('action', a)).join(t('grant.and')), category: g.category, level: label('sens', g.max_sensitivity) })
      : '';
    const top = g.category.split('.')[0];
    const restricted = meta.categories.some((c) => c.restricted && c.category === top);
    warnings.replaceChildren(...[
      restricted && t('grant.warn.restricted', { category: g.category }),
      restricted && g.actions.includes('read') && g.max_sensitivity !== 'restricted' && t('grant.warn.restricted.read'),
      g.category === '*' && t('grant.warn.star'),
    ].filter(Boolean).map((text) => h('p', { class: 'warn-text' }, text)));
  };
  for (const el of [category, max, auto, expires, ...actions.map((a) => a.box)]) el.addEventListener('input', draw);
  const filters = ['*', ...meta.categories.flatMap((c) => [`${c.category}.*`, ...c.subcategories])];
  dialog({
    title: t('grant.title', { name: agent.name }),
    wide: true,
    body: h('div', { class: 'stack' },
      h('datalist', { id: 'filter-list' }, filters.map((f) => h('option', { value: f }))),
      field(t('grant.category'), category, t('grant.category.hint')),
      field(t('grant.actions'), h('div', { class: 'stack' }, actions.map((a) => h('label', { class: 'radio' }, a.box, h('span', {}, t(`grant.action.${a.name}`)))))),
      h('div', { class: 'row' }, field(t('grant.max'), max), field(t('grant.auto'), auto), field(t('grant.expires'), expires)),
      summary,
      warnings,
      h('p', { class: 'notice' }, meta.notices.grant),
    ),
    actions: [{ label: t('grant.go'), kind: 'primary', run: async () => { await post('/api/grants/add', { agent: agent.id, grant: read() }); await renderView(); return true; } }],
  });
  category.focus();
}

async function agentsView(page) {
  const { agents } = await get('/api/agents');
  const change = (path, body) => async () => { await attempt(() => post(path, body)); await renderView(); };
  const toggle = (agent, path, on, text, hint) => h('label', { class: 'switch' },
    h('input', { type: 'checkbox', checked: on, onchange: (event) => change(path, { id: agent.id, on: event.currentTarget.checked })() }),
    h('span', {}, h('strong', {}, text), h('small', {}, hint)),
  );
  add(page, h('header', { class: 'page-head with-action' }, h('h1', {}, t('agents.title')), button(t('agents.add'), addAgentDialog, 'primary')));
  if (agents.length === 0) {
    add(page, empty(t('agents.empty.title'), t('agents.empty.text')));
    return true;
  }
  for (const a of agents) {
    const withKey = (path, title, text, confirm) => async () => {
      if (!(await ask({ title, text, confirm, danger: true }))) return;
      const secret = await attempt(() => post(path, { id: a.id }));
      await renderView();
      if (secret?.client_key) keyDialog(a.name, secret);
    };
    const rename = () => {
      const input = h('input', { type: 'text', value: a.name });
      dialog({ title: t('agents.rename.title', { name: a.name }), body: field(t('agents.new.name'), input), actions: [{ label: t('common.save'), kind: 'primary', run: async () => { await post('/api/agents/rename', { id: a.id, name: input.value }); await renderView(); return true; } }] });
      input.focus();
    };
    add(page, h('article', { class: 'card agent' },
      h('div', { class: 'agent-head' },
        h('div', {}, h('h2', {}, a.name), h('p', { class: 'dim' }, h('code', {}, a.id), ` · ${t('agents.added', { when: when(a.created_at) })}`)),
        !a.has_key && chip(t('agents.nokey'), 'bad'),
      ),
      h('h3', {}, t('agents.grants')),
      a.grants.length === 0
        ? h('p', { class: 'note' }, t('agents.grants.none'))
        : h('div', { class: 'grant-list' }, a.grants.map((g) => h('div', { class: 'grant' }, describeGrant(g), button(t('agents.grant.revoke'), async () => {
          const yes = await ask({ title: t('agents.grant.revoke.title'), text: t('agents.grant.revoke.text', { name: a.name, category: g.category, actions: g.actions.map((x) => label('action', x)).join(t('grant.and')) }), confirm: t('agents.grant.revoke'), danger: true });
          if (yes) await change('/api/grants/revoke', { id: g.id })();
        }, 'small danger')))),
      h('div', { class: 'row' }, button(t('agents.grant.add'), () => addGrantDialog(a), 'small')),
      h('div', { class: 'switches' },
        toggle(a, '/api/agents/always-ask', a.always_ask, t('agents.always_ask'), t('agents.always_ask.hint')),
        toggle(a, '/api/agents/confirm-in-chat', a.confirm_in_conversation, t('agents.confirm_chat'), t('agents.confirm_chat.hint')),
      ),
      h('div', { class: 'row' },
        button(t('agents.rotate'), withKey('/api/agents/rotate-key', t('agents.rotate.title', { name: a.name }), t('agents.rotate.text'), t('agents.rotate')), 'small'),
        a.has_key && button(t('agents.revoke'), withKey('/api/agents/revoke-key', t('agents.revoke.title', { name: a.name }), t('agents.revoke.text'), t('agents.revoke')), 'small'),
        button(t('agents.rename'), rename, 'small'),
        button(t('agents.remove'), withKey('/api/agents/remove', t('agents.remove.title', { name: a.name }), t('agents.remove.text'), t('agents.remove')), 'small danger'),
      ),
    ));
  }
  return true;
}

async function activityView(page) {
  const { agents } = await get('/api/agents');
  let limit = 100;
  const filter = h('select', {}, h('option', { value: '' }, t('activity.all')), agents.map((a) => h('option', { value: a.id }, a.name)));
  const body = h('div', {});
  const draw = async () => {
    const data = await get(`/api/audit?limit=${limit}${filter.value ? `&agent=${encodeURIComponent(filter.value)}` : ''}`);
    body.replaceChildren(
      data.entries.length > 0 ? activityTable(data.entries) : h('p', { class: 'note' }, t('activity.empty')),
      data.entries.length >= limit && limit < 1000 ? h('div', { class: 'row' }, button(t('activity.more'), () => { limit = Math.min(1000, limit * 2); attempt(draw); })) : '',
    );
  };
  filter.addEventListener('change', () => attempt(draw));
  await draw();
  add(page, 
    h('header', { class: 'page-head' }, h('h1', {}, t('activity.title')), h('p', { class: 'lead' }, t('activity.lead'))),
    h('div', { class: 'toolbar' }, filter),
    body,
  );
  return true;
}

async function backupsView(page) {
  const data = await get('/api/backups');
  const dir = h('input', { type: 'text', spellcheck: false, value: data.dir ?? '', placeholder: '~/Documents/pai-backups' });
  const saveDir = () => attempt(async () => {
    const saved = await post('/api/backups/folder', { dir: dir.value });
    toast(t('backups.folder.saved', { dir: saved.dir }));
    await renderView();
  });
  const key = h('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: false, placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX' });
  const verdict = h('p', {});
  const verify = () => attempt(async () => {
    const { ok } = await post('/api/recovery/verify', { recovery_key: key.value });
    key.value = '';
    verdict.className = ok ? 'ok-text' : 'bad-text';
    verdict.textContent = ok ? t('backups.verify.ok') : t('backups.verify.no');
  });
  add(page, 
    h('header', { class: 'page-head' }, h('h1', {}, t('backups.title')), h('p', { class: 'lead' }, t('backups.lead'))),
    h('section', { class: 'card' },
      h('h2', {}, t('backups.folder')),
      !data.dir && h('p', { class: 'bad-text' }, t('backups.folder.none')),
      h('div', { class: 'row end' }, field(t('backups.folder'), dir), button(t('common.save'), saveDir, 'primary')),
      h('p', { class: 'field-hint' }, t('backups.folder.hint')),
    ),
    h('section', { class: 'card' },
      h('div', { class: 'section-head' },
        h('h2', {}, t('backups.list')),
        data.dir && button(t('backups.now'), () => attempt(async () => { const b = await post('/api/backups/now'); toast(t('backups.written', { path: b.path })); await renderView(); }), 'small'),
      ),
      data.dir && h('p', { class: 'note' }, t('backups.last', { when: when(data.last) })),
      data.backups.length === 0
        ? h('p', { class: 'note' }, t('backups.list.empty'))
        : h('div', { class: 'table-wrap' }, h('table', {}, h('tbody', {}, data.backups.map((b) => h('tr', {}, h('td', { class: 'nowrap' }, when(b.created_at)), h('td', { class: 'nowrap dim' }, size(b.bytes)), h('td', { class: 'dim path' }, b.path)))))),
      h('p', { class: 'note' }, t('backups.rotation')),
    ),
    data.user_id && h('section', { class: 'card' },
      h('h2', {}, t('backups.verify.title')),
      h('p', { class: 'note' }, t('backups.verify.lead')),
      h('div', { class: 'row end' }, field(t('restore.key'), key), button(t('backups.verify.go'), verify)),
      h('p', { class: 'field-hint' }, t('restore.key.hint')),
      verdict,
    ),
    h('p', { class: 'foot' }, t('backups.cli')),
  );
  return true;
}


// ---- devices: AI hardware and maker clouds, through a relay ---------------------------------------

const SVG_NS = 'http://www.w3.org/2000/svg';

/** Draws a QR code from rows of 0 and 1. Always black on white, with the quiet zone scanners need. */
function qrImage(rows) {
  const quiet = 4;
  const size = rows.length + quiet * 2;
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
  svg.setAttribute('class', 'qr');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', t('devices.add.qr.alt'));
  const background = document.createElementNS(SVG_NS, 'rect');
  background.setAttribute('width', String(size));
  background.setAttribute('height', String(size));
  background.setAttribute('fill', '#fff');
  let d = '';
  rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) if (row[x] === '1') d += `M${x + quiet} ${y + quiet}h1v1h-1z`;
  });
  const modules = document.createElementNS(SVG_NS, 'path');
  modules.setAttribute('d', d);
  modules.setAttribute('fill', '#000');
  svg.append(background, modules);
  return svg;
}

function requestedText(requested) {
  // Each entry with the ceiling it asks for: medium unless the request names another (spec 7.4).
  return requested.length === 0 ? t('devices.request.nothing') : requested.map((r) => `${r.category}: ${r.actions.map((a) => label('action', a)).join(t('grant.and'))} (${t('devices.request.upto', { level: label('sens', r.max_sensitivity ?? 'medium') })})`).join(' · ');
}

/**
 * The fixed notice about where memory goes, with the maker's name set apart
 * in quotation marks and bold: it is what the device says about itself, and
 * must not read as part of the notice.
 */
function noticeWithMaker(key, maker) {
  const [before, after = ''] = t(key, { maker: '\u0000' }).split('\u0000');
  return h('p', { class: 'notice' }, before, h('strong', {}, `\u201c${maker}\u201d`), after);
}

/** What a device says about itself, set in quotation marks: it must not read as part of the interface's own words (spec 7.4). */
function quoted(text) {
  return `\u201c${text}\u201d`;
}

/** The owner's answer to a pairing request: all, some or none of what was asked, never more. */
function approveDialog(invite) {
  const r = invite.request;
  const name = h('input', { type: 'text', value: r.name });
  const levels = ['low', 'medium', 'high', 'restricted'];
  const rows = r.requested.map((g) => {
    const top = g.category.split('.')[0];
    const restricted = meta.categories.some((c) => c.restricted && c.category === top);
    const box = h('input', { type: 'checkbox', checked: !restricted });
    // The ceiling can only be lowered: the choices end at the one the device asked for (medium if it named none).
    const asked = g.max_sensitivity ?? 'medium';
    const max = h('select', {}, levels.slice(0, levels.indexOf(asked) + 1).map((l) => h('option', { value: l, selected: l === asked }, label('sens', l))));
    return { g, box, max, restricted, asked };
  });
  const read = () => rows.filter((x) => x.box.checked).map((x) => ({ category: x.g.category, actions: x.g.actions, max_sensitivity: x.max.value }));
  dialog({
    title: t('devices.approve.title'),
    wide: true,
    body: h('div', { class: 'stack' },
      h('p', {}, h('strong', {}, quoted(r.name)), ` · ${r.generic_name} · ${quoted(r.maker)} ${quoted(r.model)}`),
      noticeWithMaker(r.kind === 'cloud' ? 'devices.notice.cloud' : 'devices.notice.device', r.maker),
      field(t('devices.approve.name'), name, t('devices.approve.name.hint')),
      h('h3', {}, t('devices.approve.asks')),
      rows.length === 0
        ? h('p', { class: 'note' }, t('devices.request.nothing'))
        : h('div', { class: 'grant-list' }, rows.map((x) => h('label', { class: 'grant' },
          h('span', { class: 'grant-text' }, x.box, h('code', {}, x.g.category), x.g.actions.map((a) => chip(label('action', a))), x.restricted && chip(t('devices.approve.restricted'), 'bad')),
          h('span', { class: 'dim' }, t('devices.request.upto', { level: label('sens', x.asked) }), ' · ', t('devices.approve.upto'), ' ', x.max),
        ))),
      h('p', { class: 'note' }, t('devices.approve.hint')),
    ),
    actions: [
      { label: t('devices.decline'), kind: 'danger', run: async () => { await post('/api/devices/decline', { id: invite.id }); await renderView(); return true; } },
      { label: t('devices.approve.go'), kind: 'primary', run: async () => { await post('/api/devices/approve', { id: invite.id, name: name.value, grants: read() }); toast(t('devices.approve.done')); await renderView(); return true; } },
    ],
  });
}

/** Shows a pairing code and waits for a device to use it. The QR code first; a 12-character code on request. */
async function addDeviceDialog() {
  const first = await attempt(() => post('/api/devices/invite', { mode: 'qr' }));
  if (!first) return;
  const invites = [first.invite];
  const picture = h('div', { class: 'qr-box' }, qrImage(first.invite.qr));
  const remaining = h('p', { class: 'dim' });
  const codeArea = h('div', { class: 'stack' });
  let done = false;
  const showCode = async (event) => {
    event.currentTarget.disabled = true;
    const made = await attempt(() => post('/api/devices/invite', { mode: 'code' }));
    if (!made) { event.currentTarget.disabled = false; return; }
    invites.push(made.invite);
    codeArea.replaceChildren(
      h('p', { class: 'code-big' }, made.invite.code),
      h('p', { class: 'note' }, t('devices.add.code.relay', { relay: made.relay })),
    );
  };
  codeArea.append(h('div', { class: 'row' }, button(t('devices.add.code.show'), showCode, 'small')));
  const d = dialog({
    title: t('devices.add.title'),
    wide: true,
    dismissLabel: t('common.close'),
    body: h('div', { class: 'stack' },
      h('p', {}, t('devices.add.text')),
      picture,
      remaining,
      h('h3', {}, t('devices.add.code.title')),
      h('p', { class: 'note' }, t('devices.add.code.text')),
      codeArea,
    ),
  });
  const tick = async () => {
    const left = Math.max(0, Date.parse(first.invite.exp) - Date.now());
    remaining.textContent = left > 0 ? t('devices.add.remaining', { time: `${Math.floor(left / 60000)}:${String(Math.floor((left % 60000) / 1000)).padStart(2, '0')}` }) : t('devices.add.expired');
    if (left === 0) picture.classList.add('spent');
    for (const invite of invites) {
      let now;
      try {
        now = (await get(`/api/devices/invite?id=${encodeURIComponent(invite.id)}`)).invite;
      } catch {
        return;
      }
      if (now?.state === 'requested' && !done) {
        done = true;
        d.close();
        approveDialog(now);
        return;
      }
    }
  };
  const timer = setInterval(tick, 1500);
  tick();
  d.el.addEventListener('close', () => {
    clearInterval(timer);
    // Codes nobody used are withdrawn when the dialog closes. One a device answered stays, for the owner to decide.
    for (const invite of invites) post('/api/devices/invite/cancel', { id: invite.id }).catch(() => undefined);
    renderView();
  });
}

async function devicesView(page) {
  const data = await get('/api/devices');
  const change = (path, body) => async () => { await attempt(() => post(path, body)); await renderView(); };
  add(page, h('header', { class: 'page-head with-action' }, h('h1', {}, t('devices.title')), data.relay && button(t('devices.add'), addDeviceDialog, 'primary')));
  add(page, h('p', { class: 'lead' }, t('devices.lead')));

  if (!data.relay) {
    const url = h('input', { type: 'text', spellcheck: false, placeholder: t('devices.relay.placeholder') });
    add(page, h('article', { class: 'card' },
      h('h2', {}, t('devices.relay.title')),
      h('p', {}, t('devices.relay.text')),
      h('div', { class: 'row end' }, field(t('devices.relay.url'), url), button(t('common.save'), change('/api/devices/relay', { get url() { return url.value.trim(); } }), 'primary')),
    ));
    return true;
  }

  const problem = data.link && (data.link.problem === 'moved' ? t('moved.title') : !data.link.active ? t('devices.link.elsewhere') : data.link.problem ? t('devices.link.problem') : null);
  // Another relay means a new node certificate, which only the recovery key can sign (spec 8.7).
  const changeRelay = () => {
    const url = h('input', { type: 'text', spellcheck: false, placeholder: t('devices.relay.placeholder') });
    const key = h('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: false, placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX' });
    dialog({
      title: t('devices.relay.change'),
      body: [h('p', {}, t('devices.relay.change.text')), field(t('devices.relay.url'), url), field(t('restore.key'), key, t('restore.key.hint'))],
      actions: [{ label: t('common.save'), kind: 'primary', run: async () => { await post('/api/devices/relay', { url: url.value.trim(), recovery_key: key.value }); await renderView(); return true; } }],
    });
  };
  add(page, h('p', { class: 'dim' }, t('devices.relay.using', { relay: data.relay }), ' · ', h('button', { class: 'btn small ghost', type: 'button', onclick: changeRelay }, t('devices.relay.change')), problem && ' · ', problem && h('span', { class: 'warn-text' }, problem)));

  for (const invite of data.requests) {
    const r = invite.request;
    add(page, h('article', { class: 'card risky' },
      h('h2', {}, t('devices.request.title', { name: r.name })),
      h('p', { class: 'dim' }, `${r.generic_name} · ${quoted(r.maker)} ${quoted(r.model)}`),
      h('p', {}, t('devices.request.asks'), ' ', requestedText(r.requested)),
      h('div', { class: 'row' }, button(t('devices.request.review'), () => approveDialog(invite), 'primary'), button(t('devices.decline'), change('/api/devices/decline', { id: invite.id }), 'danger')),
    ));
  }

  // Removed devices, and whether each confirmed that it deleted what it held.
  const removedCard = () => data.removed.length > 0 && add(page, h('article', { class: 'card' },
    h('h2', {}, t('devices.removed.title')),
    h('p', { class: 'note' }, t('devices.removed.lead')),
    data.removed.map((r) => h('p', {}, h('strong', {}, r.name), ` · ${r.generic_name} · `,
      r.state === 'waiting' ? t('devices.removed.waiting', { when: when(r.unpaired_at) })
        : r.state === 'confirmed' ? t('devices.removed.confirmed', { when: when(r.ended_at) })
          : t('devices.removed.unconfirmed', { when: when(r.unpaired_at) }))),
  ));
  if (data.devices.length === 0 && data.requests.length === 0) {
    add(page, empty(t('devices.empty.title'), t('devices.empty.text'), button(t('devices.add'), addDeviceDialog, 'primary')));
    removedCard();
    return true;
  }
  for (const dv of data.devices) {
    const rename = () => {
      const input = h('input', { type: 'text', value: dv.name });
      dialog({ title: t('agents.rename.title', { name: dv.name }), body: field(t('agents.new.name'), input), actions: [{ label: t('common.save'), kind: 'primary', run: async () => { await post('/api/devices/rename', { id: dv.id, name: input.value }); await renderView(); return true; } }] });
      input.focus();
    };
    const remove = async () => {
      if (await ask({ title: t('devices.remove.title', { name: dv.name }), text: t('devices.remove.text'), confirm: t('agents.remove'), danger: true })) await change('/api/devices/remove', { id: dv.id })();
    };
    add(page, h('article', { class: 'card agent' },
      h('div', { class: 'agent-head' },
        h('div', {},
          h('h2', {}, dv.name),
          h('p', { class: 'dim' }, `${dv.maker} ${dv.model} · `, h('code', {}, dv.id), ` · ${t('agents.added', { when: when(dv.created_at) })}`),
        ),
        h('div', { class: 'row' }, chip(dv.generic_name), dv.kind === 'cloud' && chip(t('devices.kind.cloud'))),
      ),
      h('p', { class: 'dim' },
        t('devices.seen', { when: dv.last_seen_at ? when(dv.last_seen_at) : t('common.never') }),
        dv.waiting_to_send > 0 && ` · ${t('devices.waiting', { n: dv.waiting_to_send })}`,
        dv.deletions_pending > 0 && ` · ${t('devices.deletions', { n: dv.deletions_pending })}`,
      ),
      h('p', { class: 'note' }, t('devices.agents_see', { name: dv.generic_name })),
      h('h3', {}, t('agents.grants')),
      dv.grants.length === 0
        ? h('p', { class: 'note' }, t('devices.grants.none'))
        : h('div', { class: 'grant-list' }, dv.grants.map((g) => h('div', { class: 'grant' }, describeGrant(g), button(t('agents.grant.revoke'), async () => {
          const yes = await ask({ title: t('agents.grant.revoke.title'), text: t('devices.grant.revoke.text', { name: dv.name, category: g.category }), confirm: t('agents.grant.revoke'), danger: true });
          if (yes) await change('/api/grants/revoke', { id: g.id })();
        }, 'small danger')))),
      h('div', { class: 'row' },
        button(t('agents.grant.add'), () => addGrantDialog({ id: dv.id, name: dv.name }), 'small'),
        button(t('agents.rename'), rename, 'small'),
        button(t('agents.remove'), remove, 'small danger'),
      ),
    ));
  }
  removedCard();
  return true;
}

const VIEWS = { overview: overviewView, review: reviewView, memories: memoriesView, agents: agentsView, devices: devicesView, activity: activityView, backups: backupsView };

start();

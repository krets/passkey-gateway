// Admin UI behaviour. Loaded after webauthn.js; no inline script anywhere (strict CSP).
// Every page works without it except the edit dialogs and the people filter.

// Step-up: a fresh user-verifying assertion from the signed-in passkey.
async function stepUp() {
  const opts = await post('/api/stepup/options');
  if (opts.error) throw new Error(opts.error);
  opts.challenge = b64u.dec(opts.challenge);
  (opts.allowCredentials || []).forEach(c => c.id = b64u.dec(c.id));
  const cred = await navigator.credentials.get({ publicKey: opts });
  const res = await post('/api/stepup/verify', { credential: credJSON(cred) });
  if (res.error) throw new Error(res.error);
  return res;
}

const loadedAt = Date.now();
function stepUpFresh() {
  const m = document.querySelector('meta[name=stepup-remaining]');
  const remaining = m ? Number(m.content) : 0;
  return Date.now() < loadedAt + (remaining - 5) * 1000;
}

function scopeTokens(text) { return (text || '').split(/[\s,]+/).filter(Boolean); }

function needsStepUp(form) {
  const rule = form.dataset.stepup;
  if (rule === undefined) return false;
  if (rule === 'star') {
    const star = form.querySelector('input[name=scope][value="*"]:checked');
    const other = form.querySelector('[name=scopes_other]');
    const admin = form.querySelector('[name=admin][type=checkbox]');
    return Boolean(star) || scopeTokens(other && other.value).includes('*') || Boolean(admin && admin.checked);
  }
  if (rule === 'save') return form.dataset.op !== 'preview';
  if (rule === 'edit') return editChanges(form).stepup;
  return true;
}

document.addEventListener('click', e => {
  const btn = e.target.closest('button[name=op]');
  if (btn && btn.form) btn.form.dataset.op = btn.value;
  const copy = e.target.closest('[data-copy]');
  if (copy) navigator.clipboard.writeText(document.getElementById(copy.dataset.copy).textContent);
});

document.addEventListener('submit', async e => {
  const form = e.target;
  if (e.submitter && e.submitter.formMethod === 'dialog') return;  // Cancel in a <dialog>
  if (form.dataset.confirm && !confirm(form.dataset.confirm)) { e.preventDefault(); return; }
  if (form.dataset.stepup === 'edit' && editChanges(form).makesAdmin
      && !confirm(`Let ${form.dataset.name} open the admin panel?`)) { e.preventDefault(); return; }
  if (!needsStepUp(form) || stepUpFresh()) return;
  e.preventDefault();
  try {
    await stepUp();
  } catch (err) { setErr(explain(err)); return; }
  const op = form.dataset.op;
  if (op) {  // form.submit() drops the clicked button's name/value
    const hidden = Object.assign(document.createElement('input'), { type: 'hidden', name: 'op', value: op });
    form.append(hidden);
  }
  form.submit();
});

const enter = document.getElementById('enter');
if (enter) enter.addEventListener('click', async () => {
  setErr('');
  try { await stepUp(); location.reload(); } catch (err) { setErr(explain(err)); }
});

// ---- People list: sections, filter ------------------------------------------

const peopleTable = document.querySelector('table.people');
const inactive = document.getElementById('sec-inactive');
let inactiveOpenedByUser = false;

function setCollapsed(tbody, collapsed) {
  if (!tbody) return;
  tbody.classList.toggle('collapsed', collapsed);
  const t = tbody.querySelector('.sec-toggle');
  if (t) t.setAttribute('aria-expanded', String(!collapsed));
}
document.addEventListener('click', e => {
  const t = e.target.closest('.sec-toggle');
  if (!t) return;
  const tbody = t.closest('tbody');
  const open = tbody.classList.contains('collapsed');
  setCollapsed(tbody, !open);
  if (tbody === inactive) inactiveOpenedByUser = open;
});

// Case- and diacritic-insensitive: "jurgen" finds "Jürgen".
function norm(s) { return (s || '').normalize('NFD').replace(/\p{M}/gu, '').toLowerCase(); }

const filter = document.getElementById('filter');

// The list's sort and filter, carried by name links (?back=), sort links and the
// forms' back targets, so they survive a visit to a person page or an action.
function syncListLinks(q) {
  const url = new URL(location.href);
  if (q) url.searchParams.set('q', q); else url.searchParams.delete('q');
  history.replaceState(null, '', url.pathname + url.search + url.hash);
  const listQuery = url.searchParams.toString();
  document.querySelectorAll('table.people a[data-sort]').forEach(a => {
    const u = new URL(a.href);
    if (q) u.searchParams.set('q', q); else u.searchParams.delete('q');
    a.href = u.pathname + u.search;
  });
  document.querySelectorAll('table.people td.c-name > a').forEach(a => {
    const u = new URL(a.href);
    if (listQuery) u.searchParams.set('back', listQuery); else u.searchParams.delete('back');
    a.href = u.pathname + u.search;
  });
  document.querySelectorAll('table.people form input[name=back]').forEach(i => {
    const hash = i.value.includes('#') ? i.value.slice(i.value.indexOf('#')) : '';
    i.value = '/' + (listQuery ? '?' + listQuery : '') + hash;
  });
}

function applyFilter(q, { sync = true } = {}) {
  if (!peopleTable) return;
  const terms = norm(q).split(/\s+/).filter(Boolean);
  let total = 0;
  peopleTable.querySelectorAll('tbody.sec').forEach(tbody => {
    let n = 0;
    tbody.querySelectorAll('tr.person').forEach(tr => {
      const scopes = tr.dataset.scopes || '';
      const hay = norm(`${tr.dataset.name} ${scopes}${scopes.split(' ').includes('*') ? ' all' : ''}`);
      const hit = terms.every(t => hay.includes(t));
      tr.hidden = !hit;
      if (hit) n++;
    });
    total += n;
    tbody.hidden = n === 0;
    const count = tbody.querySelector('.sec-head .count');
    if (count) count.textContent = `· ${n}`;
  });
  if (inactive && !inactiveOpenedByUser) {
    const matches = [...inactive.querySelectorAll('tr.person')].some(tr => !tr.hidden);
    setCollapsed(inactive, !(terms.length && matches));
  }
  const none = document.getElementById('nomatch');
  if (none) none.hidden = !(terms.length && total === 0);
  if (sync) syncListLinks(q.trim());
}

if (filter) {
  document.getElementById('filterbar').hidden = false;
  filter.addEventListener('input', () => applyFilter(filter.value));
  filter.addEventListener('keydown', e => {
    if (e.key === 'Escape' && filter.value) { e.preventDefault(); filter.value = ''; applyFilter(''); }
  });
  document.addEventListener('keydown', e => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.target.closest('input, textarea, select, [contenteditable]') || document.querySelector('dialog[open]')) return;
    e.preventDefault();
    filter.focus();
    filter.select();
  });
}
if (peopleTable) {
  setCollapsed(inactive, true);
  applyFilter(filter ? filter.value : '', { sync: false });
}

// After an action, briefly highlight the person's row, opening its section if needed.
function revealRow(row) {
  if (!row) return;
  const tbody = row.closest('tbody.collapsed');
  if (tbody) { setCollapsed(tbody, false); if (tbody === inactive) inactiveOpenedByUser = true; }
  row.scrollIntoView({ block: 'nearest' });
}
const flashed = document.querySelector('.flash[data-account]');
if (flashed) {
  const r = document.getElementById('account-' + flashed.dataset.account);
  if (r) { r.classList.add('hl'); revealRow(r); }
}
if (location.hash.startsWith('#account-')) revealRow(document.querySelector(location.hash));

// ---- ⋮ menus ------------------------------------------------------------------
// Placed under their button, right-aligned to it (flipped up near the bottom of
// the window). They are position: fixed, so scrolling moves them with their button
// and closes them once it is out of view.

function kebabOf(menu) { return document.querySelector(`[popovertarget="${menu.id}"]`); }
function placeMenu(menu) {
  const r = kebabOf(menu).getBoundingClientRect();
  if (r.bottom < 0 || r.top > window.innerHeight) { menu.hidePopover(); return; }
  menu.style.right = (document.documentElement.clientWidth - r.right) + 'px';
  const h = menu.offsetHeight;
  const below = r.bottom + 4 + h <= window.innerHeight || r.top - 4 - h < 0;
  menu.style.top = (below ? r.bottom + 4 : r.top - 4 - h) + 'px';
}
document.addEventListener('toggle', e => {
  const menu = e.target;
  if (!menu.classList || !menu.classList.contains('menu')) return;
  if (e.newState !== 'open') {
    // Esc or a click elsewhere: focus goes back to the ⋮ unless a dialog took it.
    const a = document.activeElement;
    if (!document.querySelector('dialog[open]') && (!a || a === document.body || menu.contains(a))) {
      kebabOf(menu).focus({ preventScroll: true });
    }
    return;
  }
  placeMenu(menu);
  const first = menu.querySelector('button:not([disabled])');
  if (first) first.focus({ preventScroll: true });
}, true);
document.addEventListener('keydown', e => {
  const menu = e.target.closest && e.target.closest('.menu:popover-open');
  if (!menu || !['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
  e.preventDefault();
  const items = [...menu.querySelectorAll('button:not([disabled])')];
  const i = items.indexOf(document.activeElement);
  const next = e.key === 'Home' ? 0 : e.key === 'End' ? items.length - 1
    : (i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length;
  items[next].focus();
});
window.addEventListener('scroll', () => {
  document.querySelectorAll('.menu:popover-open').forEach(placeMenu);
}, { passive: true });

// ---- Scope chips ----------------------------------------------------------------
// Ticking "all (*)" unticks and disables the rest, so only "*" is submitted.
// Other… takes custom names; ones no host pattern uses are flagged as you type.

function knownScopes(pick) { return JSON.parse(pick.dataset.known || '[]'); }
function syncPick(pick) {
  const star = pick.querySelector('input[name=scope][value="*"]');
  const all = star && star.checked;
  pick.querySelectorAll('input[name=scope]').forEach(cb => {
    if (cb === star) return;
    if (all) cb.checked = false;
    cb.disabled = all;
  });
  const other = pick.querySelector('[name=scopes_other]');
  if (other) {
    other.disabled = all;
    const known = knownScopes(pick);
    const unknown = scopeTokens(other.value).filter(t => t !== '*' && !known.includes(t));
    const note = pick.querySelector('.unknown-note');
    note.textContent = all || !unknown.length ? ''
      : `No host pattern uses ${unknown.join(', ')}: ${unknown.length === 1 ? 'it grants' : 'they grant'} nothing yet.`;
    other.classList.toggle('unknown-input', !all && unknown.length > 0);
  }
}
function setPick(pick, scopes) {
  const tokens = scopeTokens(scopes);
  const boxes = [...pick.querySelectorAll('input[name=scope]')];
  boxes.forEach(cb => { cb.checked = tokens.includes(cb.value); });
  const custom = tokens.filter(t => !boxes.some(cb => cb.value === t));
  const other = pick.querySelector('[name=scopes_other]');
  other.value = custom.join(' ');
  pick.querySelector('details.other').open = custom.length > 0;
  syncPick(pick);
}
document.addEventListener('change', e => {
  const pick = e.target.closest('.scope-pick');
  if (pick) syncPick(pick);
});
document.addEventListener('input', e => {
  const pick = e.target.closest('.scope-pick');
  if (pick) syncPick(pick);
});
document.querySelectorAll('.scope-pick').forEach(syncPick);

// ---- Access preview -------------------------------------------------------------
// Dates in the server's time zone, formatted like the server's: 19 Dec 2026, 01:57.

const MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
function fmtDate(ms) {
  const m = document.querySelector('meta[name=tz-offset]');
  const d = new Date(ms + (m ? Number(m.content) : 0) * 1000);
  const p = n => String(n).padStart(2, '0');
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}, ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}`;
}
function daysText(n) { return `${n} day${n === 1 ? '' : 's'}`; }
function accessPreview(mode, daysValue) {
  const days = Number(daysValue);
  if (mode === 'none') return 'No expiry';
  if (!(days > 0)) return 'Enter a number of days';
  if (mode === 'after_approval') return `Access ends ${daysText(days)} after first approval`;
  return `Access ends ${fmtDate(Date.now() + days * 864e5)}`;
}
document.querySelectorAll('[data-preview-for]').forEach(p => {
  const input = document.getElementById(p.dataset.previewFor);
  const update = () => { p.textContent = input.value.trim() ? accessPreview('after_approval', input.value) : 'No expiry'; };
  input.addEventListener('input', update);
  update();
});

// ---- The Edit dialog -------------------------------------------------------------
// Scopes, access, passkey limit and admin for one person, on the list and the person
// page. It starts from the person's current values ([data-person-id] attributes), so
// saving it untouched changes nothing. Access counts as changed only once one of its
// controls is touched, so editing scopes never renews or rounds an expiry.

const dlg = document.getElementById('edit');
let opener = null;

function chosenScopes(form) {
  const ticked = [...form.querySelectorAll('input[name=scope]:checked:not(:disabled)')].map(c => c.value);
  const other = form.querySelector('[name=scopes_other]');
  const all = [...ticked, ...(other && !other.disabled ? scopeTokens(other.value) : [])];
  return all.includes('*') ? '*' : [...new Set(all)].sort().join(' ');
}
function editChanges(form) {
  const d = form.dataset;
  const admin = form.querySelector('#edit-admin');
  const adminChanged = !admin.disabled && admin.checked !== (d.admin === '1');
  return { stepup: chosenScopes(form) !== d.scopes || adminChanged,
           makesAdmin: adminChanged && admin.checked };
}
function accessSync() {
  const f = dlg.querySelector('form');
  const mode = (f.querySelector('input[name=mode]:checked') || {}).value;
  const days = document.getElementById('edit-days');
  days.disabled = mode === 'none';
  document.getElementById('edit-preview').textContent = f.elements.access_changed.value
    ? accessPreview(mode, days.value) : `Unchanged: ${f.dataset.access}.`;
}
if (dlg) {
  const touched = e => {
    if (e.target.name === 'mode' || e.target.id === 'edit-days') {
      dlg.querySelector('form').elements.access_changed.value = '1';
      accessSync();
    }
  };
  dlg.addEventListener('change', touched);
  dlg.addEventListener('input', touched);
  dlg.addEventListener('click', touched);  // re-clicking the selected radio fires no change
  dlg.addEventListener('close', () => { if (opener) opener.focus(); opener = null; });
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-edit]');
  if (!b || !dlg) return;
  const d = b.closest('[data-person-id]').dataset;
  const f = dlg.querySelector('form');
  f.action = `/accounts/${d.personId}`;
  f.elements.back.value = d.back || (location.pathname + location.search + '#account-' + d.personId);
  Object.assign(f.dataset, { name: d.name, scopes: d.scopes, admin: d.admin, access: d.access });
  document.getElementById('edit-title').textContent = `Edit · ${d.name}`;

  const pick = f.querySelector('.scope-pick');
  setPick(pick, d.scopes);

  const approved = d.approved === '1';
  const after = f.querySelector('label[data-mode=after_approval]');
  after.hidden = approved;
  after.querySelector('input').disabled = approved;
  const mode = approved && d.mode === 'after_approval' ? 'from_now' : d.mode;
  f.querySelectorAll('input[name=mode]').forEach(r => { r.checked = r.value === mode; });
  document.getElementById('edit-days').value = d.days || '';
  f.elements.access_changed.value = '';
  accessSync();

  document.getElementById('edit-max').value = d.max;
  document.getElementById('edit-max-hint').textContent = `${d.used} in use now, counting open invites.`;

  // A locked box is disabled along with its marker, so it is not read as "unticked".
  const admin = document.getElementById('edit-admin'), lock = d.adminLock || '';
  admin.checked = d.admin === '1';
  admin.disabled = Boolean(lock);
  f.elements.admin_shown.disabled = Boolean(lock);
  document.getElementById('edit-admin-label').title = lock;

  const menu = b.closest('[popover]');
  opener = menu ? kebabOf(menu) : b;
  dlg.showModal();  // before hiding the menu, so its toggle handler leaves focus alone
  if (menu) menu.hidePopover();
  const first = pick.querySelector('input:not([disabled])');
  if (first) first.focus();
});

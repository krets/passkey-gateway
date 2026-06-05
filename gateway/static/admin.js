// Admin UI behaviour. Loaded after webauthn.js; no inline script anywhere (strict CSP).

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

function needsStepUp(form) {
  const rule = form.dataset.stepup;
  if (rule === undefined) return false;
  if (rule === 'star') {
    const scopes = (form.querySelector('[name=scopes]') || {}).value || '';
    const admin = form.querySelector('[name=admin][type=checkbox]');
    return scopes.split(/[\s,]+/).includes('*') || Boolean(admin && admin.checked);
  }
  if (rule === 'save') return form.dataset.op !== 'preview';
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

// People table: click a row (or its ▸ button) to show its passkeys; #account-N opens that row.
function toggleRow(row, open) {
  const detail = document.getElementById(row.dataset.expand);
  if (!detail) return;
  const show = open === undefined ? detail.hidden : open;
  detail.hidden = !show;
  row.classList.toggle('open', show);
  const tw = row.querySelector('button.twisty');
  if (tw) tw.setAttribute('aria-expanded', String(show));
}
document.addEventListener('click', e => {
  const tw = e.target.closest('button.twisty');
  const row = e.target.closest('tr[data-expand]');
  if (tw && row) toggleRow(row);
  else if (row && !e.target.closest('a, button, input, form, [popover]')) toggleRow(row);
  const jump = e.target.closest('a[href^="#account-"]');
  if (jump) { const r = document.querySelector(jump.getAttribute('href')); if (r) toggleRow(r, true); }
});
function openFromHash() {
  const row = location.hash.startsWith('#account-') && document.querySelector(location.hash);
  if (row && row.dataset.expand) toggleRow(row, true);
}
openFromHash();

// After creating an invite or editing a person, briefly highlight their row.
const flashed = document.querySelector('.flash[data-account]');
if (flashed) {
  const r = document.getElementById('account-' + flashed.dataset.account);
  if (r) r.classList.add('hl');
}

// ⋮ menus: placed under their button, right-aligned to it (flipped up near the
// bottom of the window). Closed on scroll, since they are position: fixed.
document.addEventListener('beforetoggle', e => {
  const menu = e.target;
  if (!menu.classList || !menu.classList.contains('menu') || e.newState !== 'open') return;
  const btn = document.querySelector(`[popovertarget="${menu.id}"]`);
  const r = btn.getBoundingClientRect();
  menu.style.right = (document.documentElement.clientWidth - r.right) + 'px';
  menu.style.top = (r.bottom + 4) + 'px';
}, true);
document.addEventListener('toggle', e => {
  const menu = e.target;
  if (!menu.classList || !menu.classList.contains('menu') || e.newState !== 'open') return;
  const h = menu.offsetHeight;
  const btn = document.querySelector(`[popovertarget="${menu.id}"]`).getBoundingClientRect();
  if (btn.bottom + 4 + h > window.innerHeight && btn.top - 4 - h > 0) menu.style.top = (btn.top - 4 - h) + 'px';
  const first = menu.querySelector('button');
  if (first) first.focus();
}, true);
window.addEventListener('scroll', () => {
  document.querySelectorAll('.menu:popover-open').forEach(m => m.hidePopover());
}, { passive: true });

// Scope checkboxes kept in sync with their text input (which still takes any name).
function scopeTokens(input) { return input.value.split(/[\s,]+/).filter(Boolean); }
function syncPicker(input) {
  document.querySelectorAll(`.scope-pick[data-for="${input.id}"] input`).forEach(cb => {
    cb.checked = scopeTokens(input).includes(cb.value);
  });
}
document.addEventListener('change', e => {
  const cb = e.target.closest('.scope-pick input');
  if (!cb) return;
  const input = document.getElementById(cb.closest('.scope-pick').dataset.for);
  let tokens = scopeTokens(input).filter(t => t !== cb.value);
  if (cb.checked) tokens.push(cb.value);
  input.value = tokens.join(' ');
  syncPicker(input);
});
document.addEventListener('input', e => {
  if (e.target.id && document.querySelector(`.scope-pick[data-for="${e.target.id}"]`)) syncPicker(e.target);
});
document.querySelectorAll('.scope-pick').forEach(p => {
  const input = document.getElementById(p.dataset.for);
  if (input) syncPicker(input);
});

// The shared edit dialog behind "Edit scopes…", "Access…" and "Passkey limit…".
// It starts from the person's current value, so saving it untouched changes nothing.
const EDITS = {
  scopes: { path: '/scopes', name: 'scopes', title: 'Edit scopes', label: 'Scopes', type: 'text',
            value: d => d.scopes, stepup: true, pick: true,
            hint: () => 'Space-separated. A name no host pattern uses grants nothing.' },
  access: { path: '/access', name: 'days', title: 'Access', label: 'Days from now', type: 'number',
            value: d => d.days, min: '0.01', step: 'any', optional: true,
            hint: d => `Currently: ${d.access}. Blank means no expiry.` },
  max:    { path: '/passkeys', name: 'max_passkeys', title: 'Passkey limit', label: 'Passkeys allowed',
            type: 'number', value: d => d.max, min: '1', step: '1', hint: () => '' },
};
document.addEventListener('click', e => {
  const b = e.target.closest('[data-edit]');
  if (!b) return;
  const tr = b.closest('tr.person'), d = tr.dataset, cfg = EDITS[b.dataset.edit];
  const dlg = document.getElementById('edit'), f = dlg.querySelector('form');
  const i = document.getElementById('edit-input');
  f.action = `/accounts/${d.id}${cfg.path}`;
  f.elements.back.value = location.pathname + location.search + '#account-' + d.id;
  if (cfg.stepup) f.dataset.stepup = '1'; else delete f.dataset.stepup;
  i.name = cfg.name; i.type = cfg.type; i.required = !cfg.optional;
  ['min', 'step'].forEach(a => cfg[a] ? i.setAttribute(a, cfg[a]) : i.removeAttribute(a));
  i.value = cfg.value(d) || '';
  document.getElementById('edit-title').textContent = `${cfg.title} · ${d.name}`;
  document.getElementById('edit-label').textContent = cfg.label;
  document.getElementById('edit-hint').textContent = cfg.hint(d);
  document.getElementById('edit-pick').hidden = !cfg.pick;
  syncPicker(i);
  const menu = b.closest('[popover]');
  if (menu) menu.hidePopover();
  dlg.showModal();
  i.focus(); i.select();
});

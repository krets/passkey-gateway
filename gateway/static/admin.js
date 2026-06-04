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

// People table: click a row to show its details; #account-N opens that row.
function toggleRow(row, open) {
  const detail = document.getElementById(row.dataset.expand);
  if (!detail) return;
  const show = open === undefined ? detail.hidden : open;
  detail.hidden = !show;
  row.classList.toggle('open', show);
}
document.addEventListener('click', e => {
  const row = e.target.closest('tr[data-expand]');
  if (row && !e.target.closest('a, button, input, form')) toggleRow(row);
  const jump = e.target.closest('a[href^="#account-"]');
  if (jump) { const r = document.querySelector(jump.getAttribute('href')); if (r) toggleRow(r, true); }
});
function openFromHash() {
  const row = location.hash.startsWith('#account-') && document.querySelector(location.hash);
  if (row && row.dataset.expand) toggleRow(row, true);
}
openFromHash();

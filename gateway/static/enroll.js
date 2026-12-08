const token = location.hash.slice(1);
async function enroll() {
  setErr('');
  try {
    const opts = await post('/api/enroll/options', { token });
    if (opts.error) return setErr(opts.error);
    opts.challenge = b64u.dec(opts.challenge);
    opts.user.id = b64u.dec(opts.user.id);
    (opts.excludeCredentials || []).forEach(c => c.id = b64u.dec(c.id));
    const cred = await navigator.credentials.create({ publicKey: opts });
    const label = document.getElementById('label').value;
    const res = await post('/api/enroll/verify', { credential: credJSON(cred), label });
    if (res.error) return setErr(res.error);
    document.getElementById('form').hidden = true;
    const card = document.getElementById('enroll-card');
    if (res.approved) {
      if (card) {
        card.classList.remove('card-accent');
        card.classList.add('card-ok');
        const st = card.querySelector('.stamp');
        if (st) st.textContent = 'READY';
      }
      if (res.admin_url) {
        document.getElementById('ready-admin-link').href = res.admin_url;
        document.getElementById('ready-admin').hidden = false;
      }
      document.getElementById('ready').hidden = false;
    } else {
      if (card) {
        card.classList.remove('card-accent');
        card.classList.add('card-warn');
        const st = card.querySelector('.stamp');
        if (st) st.textContent = 'PENDING';
      }
      document.getElementById('done').hidden = false;
      document.getElementById('pcode').textContent = res.pairing_code;
    }
  } catch (e) { setErr(explain(e)); }
}
if (!token) setErr('This link is missing its invite token.');
document.getElementById('go').addEventListener('click', enroll);

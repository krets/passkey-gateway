const params = new URLSearchParams(location.search);
const rd = params.get('rd') || '', state = params.get('state') || '';
async function login() {
  setErr('');
  try {
    const opts = await post('/api/login/options');
    if (opts.error) return setErr(opts.error);
    opts.challenge = b64u.dec(opts.challenge);
    const cred = await navigator.credentials.get({ publicKey: opts });
    const res = await post('/api/login/verify', { credential: credJSON(cred), rd, state });
    if (res.redirect) return location.assign(res.redirect);
    if (res.pairing_code) {
      document.getElementById('pending').hidden = false;
      document.getElementById('pcode').textContent = res.pairing_code;
      const card = document.getElementById('login-card');
      if (card) {
        card.classList.remove('card-accent');
        card.classList.add('card-warn');
        const st = card.querySelector('.stamp');
        if (st) st.textContent = 'PENDING';
      }
      return;
    }
    setErr(res.error);
  } catch (e) { setErr(explain(e)); }
}
document.getElementById('go').addEventListener('click', login);

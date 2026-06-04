const rd = new URLSearchParams(location.search).get('rd') || '';
async function login() {
  setErr('');
  try {
    const opts = await post('/api/login/options');
    if (opts.error) return setErr(opts.error);
    opts.challenge = b64u.dec(opts.challenge);
    const cred = await navigator.credentials.get({ publicKey: opts });
    const res = await post('/api/login/verify', { credential: credJSON(cred), rd });
    if (res.redirect) return location.assign(res.redirect);
    if (res.pairing_code) {
      document.getElementById('pending').hidden = false;
      document.getElementById('pcode').textContent = res.pairing_code;
    }
    setErr(res.error);
  } catch (e) { setErr(explain(e)); }
}
document.getElementById('go').addEventListener('click', login);

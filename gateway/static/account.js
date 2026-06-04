// Self-service. Adding or revoking a passkey first needs a fresh confirmation
// with the passkey this session signed in with.
async function confirmed(url) {
  const opts = await post('/api/account/options');
  if (opts.error) return opts;
  opts.challenge = b64u.dec(opts.challenge);
  (opts.allowCredentials || []).forEach(c => c.id = b64u.dec(c.id));
  const cred = await navigator.credentials.get({ publicKey: opts });
  return post(url, { credential: credJSON(cred) });
}
const add = document.getElementById('add');
if (add) add.addEventListener('click', async () => {
  setErr('');
  try {
    const res = await confirmed('/api/account/invite');
    if (res.error) return setErr(res.error);
    document.getElementById('newlink').textContent = res.link;
    document.getElementById('newinvite').hidden = false;
    add.hidden = true;
  } catch (e) { setErr(explain(e)); }
});
document.addEventListener('click', async e => {
  if (e.target.id === 'copy')
    navigator.clipboard.writeText(document.getElementById('newlink').textContent);
  const revoke = e.target.closest('[data-revoke]');
  if (revoke) {
    if (!confirm('Revoke the passkey "' + revoke.dataset.name + '"? It stops working everywhere at once.')) return;
    setErr('');
    try {
      const res = await confirmed('/api/account/credentials/' + revoke.dataset.revoke + '/revoke');
      if (res.error) return setErr(res.error);
      location.reload();
    } catch (err) { setErr(explain(err)); }
    return;
  }
  const cancel = e.target.closest('[data-cancel]');
  if (!cancel) return;
  const res = await post('/api/account/invites/' + cancel.dataset.cancel + '/cancel');
  if (res.error) return setErr(res.error);
  location.reload();
});

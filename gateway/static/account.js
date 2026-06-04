// Self-service: confirm with the signed-in passkey, then get a one-time invite link.
const add = document.getElementById('add');
if (add) add.addEventListener('click', async () => {
  setErr('');
  try {
    const opts = await post('/api/account/options');
    if (opts.error) return setErr(opts.error);
    opts.challenge = b64u.dec(opts.challenge);
    (opts.allowCredentials || []).forEach(c => c.id = b64u.dec(c.id));
    const cred = await navigator.credentials.get({ publicKey: opts });
    const res = await post('/api/account/invite', { credential: credJSON(cred) });
    if (res.error) return setErr(res.error);
    document.getElementById('newlink').textContent = res.link;
    document.getElementById('newinvite').hidden = false;
    add.hidden = true;
  } catch (e) { setErr(explain(e)); }
});
document.addEventListener('click', async e => {
  if (e.target.id === 'copy')
    navigator.clipboard.writeText(document.getElementById('newlink').textContent);
  const cancel = e.target.closest('[data-cancel]');
  if (!cancel) return;
  const res = await post('/api/account/invites/' + cancel.dataset.cancel + '/cancel');
  if (res.error) return setErr(res.error);
  location.reload();
});

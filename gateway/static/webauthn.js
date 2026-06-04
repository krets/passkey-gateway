const b64u = {
  enc(buf) { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); },
  dec(str) { const s = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(s, c => c.charCodeAt(0)).buffer; },
};
function csrfToken() {
  const m = document.querySelector('meta[name=csrf]');
  return m ? m.content : '';
}
async function post(url, body) {
  const r = await fetch(url, { method: 'POST', body: JSON.stringify(body || {}),
    headers: { 'content-type': 'application/json', 'x-csrf-token': csrfToken() } });
  const j = await r.json().catch(() => ({ error: 'Unexpected server response' }));
  if (!r.ok && !j.error) j.error = 'Request failed (' + r.status + ')';
  return j;
}
function credJSON(c) {
  const r = c.response, out = { id: c.id, rawId: b64u.enc(c.rawId), type: c.type,
    clientExtensionResults: c.getClientExtensionResults(),
    authenticatorAttachment: c.authenticatorAttachment, response: {
      clientDataJSON: b64u.enc(r.clientDataJSON) } };
  if (r.attestationObject) {
    out.response.attestationObject = b64u.enc(r.attestationObject);
    out.response.transports = r.getTransports ? r.getTransports() : [];
  } else {
    out.response.authenticatorData = b64u.enc(r.authenticatorData);
    out.response.signature = b64u.enc(r.signature);
    out.response.userHandle = r.userHandle ? b64u.enc(r.userHandle) : null;
  }
  return out;
}
function setErr(msg) { const e = document.getElementById('err'); if (e) e.textContent = msg || ''; }
function explain(e) {
  if (e && e.name === 'NotAllowedError') return 'Cancelled, or no passkey for this site on this device.';
  if (e && e.name === 'InvalidStateError') return 'This device already has a passkey for this invite.';
  return (e && e.message) || String(e);
}

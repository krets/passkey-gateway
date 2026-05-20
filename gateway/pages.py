"""HTML for the auth host and admin UI. Deliberately dependency-free."""

from __future__ import annotations


from html import escape

CSS = """
:root { color-scheme: light dark; --fg:#1b1d22; --muted:#667; --bg:#f6f6f4; --card:#fff;
  --line:#ddd; --accent:#2d5be3; --ok:#1d7a46; --warn:#a15c00; --bad:#b3261e; }
@media (prefers-color-scheme: dark) { :root { --fg:#e8e8ea; --muted:#99a; --bg:#15161a;
  --card:#1e2026; --line:#33363e; --accent:#7b9cff; --ok:#5cc28a; --warn:#e0a54a; --bad:#ff7b72; } }
* { box-sizing: border-box; }
body { margin:0; font:15px/1.5 system-ui, sans-serif; color:var(--fg); background:var(--bg); }
main { max-width: 980px; margin: 0 auto; padding: 32px 16px; }
main.narrow { max-width: 420px; padding-top: 12vh; }
h1 { font-size: 22px; margin: 0 0 16px; } h2 { font-size: 17px; margin: 28px 0 10px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:20px; }
button, .btn { font:inherit; padding:8px 14px; border-radius:7px; border:1px solid var(--line);
  background:var(--card); color:var(--fg); cursor:pointer; }
button.primary { background:var(--accent); border-color:var(--accent); color:#fff; width:100%; padding:11px; }
button.small { padding:3px 9px; font-size:13px; }
button.danger { color:var(--bad); }
input, select { font:inherit; padding:7px 9px; border-radius:7px; border:1px solid var(--line);
  background:var(--bg); color:var(--fg); width:100%; }
label { display:block; font-size:13px; color:var(--muted); margin:10px 0 4px; }
.muted { color:var(--muted); font-size:13px; }
.err { color:var(--bad); min-height:1.5em; margin-top:10px; }
.code { font: 600 30px/1.2 ui-monospace, monospace; letter-spacing:.08em; text-align:center; margin:14px 0; }
table { width:100%; border-collapse:collapse; font-size:14px; }
th, td { text-align:left; padding:7px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
th { font-weight:600; color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.03em; }
.pill { font-size:12px; padding:1px 8px; border-radius:99px; border:1px solid currentColor; white-space:nowrap; }
.pending { color:var(--warn); } .approved { color:var(--ok); } .revoked, .expired { color:var(--bad); }
.grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0 14px; }
.row { display:flex; gap:6px; flex-wrap:wrap; align-items:center; }
.row form { display:inline-flex; gap:4px; } .row input { width:auto; }
.link { font-family: ui-monospace, monospace; word-break: break-all; padding:10px;
  background:var(--bg); border-radius:7px; border:1px dashed var(--line); }
"""

# WebAuthn needs ArrayBuffers; the server speaks base64url JSON.
WEBAUTHN_JS = """
const b64u = {
  enc(buf) { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, ''); },
  dec(str) { const s = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(s, c => c.charCodeAt(0)).buffer; },
};
async function post(url, body) {
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' },
                               body: JSON.stringify(body || {}) });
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
function setErr(msg) { document.getElementById('err').textContent = msg || ''; }
function explain(e) {
  if (e && e.name === 'NotAllowedError') return 'Cancelled, or no passkey for this site on this device.';
  if (e && e.name === 'InvalidStateError') return 'This device already has a passkey for this invite.';
  return (e && e.message) || String(e);
}
"""

LOGIN_JS = """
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
"""

ENROLL_JS = """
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
    document.getElementById('done').hidden = false;
    document.getElementById('pcode').textContent = res.pairing_code;
  } catch (e) { setErr(explain(e)); }
}
if (!token) setErr('This link is missing its invite token.');
document.getElementById('go').addEventListener('click', enroll);
"""


def page(title: str, body: str, *, narrow: bool = False, script: str = "") -> str:
    js = f"<script>{WEBAUTHN_JS}{script}</script>" if script else ""
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=referrer content=no-referrer>"
            f"<title>{escape(title)}</title><style>{CSS}</style></head>"
            f"<body><main class='{'narrow' if narrow else ''}'>{body}</main>{js}</body></html>")


def login_page(site: str, signed_in_as: str | None) -> str:
    who = ""
    if signed_in_as:
        who = (f"<p class=muted>Signed in as {escape(signed_in_as)}.</p>"
               "<form method=post action=/logout><button>Sign out</button></form><br>")
    return page(f"Sign in · {site}", f"""
<div class=card>
  <h1>{escape(site)}</h1>
  {who}
  <button id=go class=primary>Sign in with passkey</button>
  <div id=pending hidden><p class=muted>This passkey is waiting for approval. Give the admin this code:</p>
    <div class=code id=pcode></div></div>
  <div id=err class=err></div>
</div>""", narrow=True, script=LOGIN_JS)


def enroll_page(site: str) -> str:
    return page(f"Set up passkey · {site}", f"""
<div class=card>
  <h1>Set up a passkey</h1>
  <div id=form>
    <p class=muted>Create a passkey for {escape(site)} on this device.
      It stays inactive until the admin approves it.</p>
    <label for=label>Device name (optional)</label>
    <input id=label maxlength=60 placeholder="e.g. Pixel 9, MacBook">
    <br><br><button id=go class=primary>Create passkey</button>
  </div>
  <div id=done hidden>
    <p>Passkey created. Send the admin this pairing code so they can approve it:</p>
    <div class=code id=pcode></div>
    <p class=muted>After approval, sign in at <a href="/">{escape(site)}</a>.</p>
  </div>
  <div id=err class=err></div>
</div>""", narrow=True, script=ENROLL_JS)


def message_page(title: str, text: str, link: str | None = None) -> str:
    a = f"<p><a href='{escape(link)}'>Sign in with a different passkey</a></p>" if link else ""
    return page(title, f"<div class=card><h1>{escape(title)}</h1><p>{escape(text)}</p>{a}</div>",
                narrow=True)



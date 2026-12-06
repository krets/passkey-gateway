// Copy-to-clipboard button ([data-copy=<element-id>]) with checkmark feedback.
async function writeClip(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = Object.assign(document.createElement('textarea'), { value: text });
  ta.setAttribute('readonly', '');
  ta.className = 'sr';
  document.body.append(ta);
  ta.select();
  document.execCommand('copy');
  ta.remove();
}

document.addEventListener('click', async e => {
  const btn = e.target.closest('[data-copy]');
  if (!btn) return;
  const target = document.getElementById(btn.dataset.copy);
  if (!target) return;
  try {
    await writeClip(target.textContent);
    btn.classList.add('copied');
    const orig = btn.dataset.origTitle || btn.title;
    btn.dataset.origTitle = orig;
    btn.title = 'Copied!';
    clearTimeout(btn._copyTimer);
    btn._copyTimer = setTimeout(() => {
      btn.classList.remove('copied');
      btn.title = orig;
    }, 1500);
  } catch (_) {}
});

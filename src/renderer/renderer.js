'use strict';
/* global cryptofyo */

const $ = (id) => document.getElementById(id);

const el = {
  dropzone: $('dropzone'),
  fileCard: $('fileCard'),
  fileIcon: $('fileIcon'),
  fileName: $('fileName'),
  fileDetails: $('fileDetails'),
  clearFile: $('clearFile'),
  encryptPanel: $('encryptPanel'),
  encPassword: $('encPassword'),
  encPassword2: $('encPassword2'),
  meterBar: $('meterBar'),
  meterText: $('meterText'),
  eraseOriginal: $('eraseOriginal'),
  eraseHint: $('eraseHint'),
  outputNote: $('outputNote'),
  encryptBtn: $('encryptBtn'),
  unlockPanel: $('unlockPanel'),
  unlockInfo: $('unlockInfo'),
  decPassword: $('decPassword'),
  viewBtn: $('viewBtn'),
  decryptBtn: $('decryptBtn'),
  status: $('status'),
  progress: document.querySelector('.progress'),
  progressBar: $('progressBar'),
  statusText: $('statusText'),
  viewerTitle: $('viewerTitle'),
  stage: $('stage'),
  emptyViewer: $('emptyViewer'),
  image: $('image'),
  encBadge: $('encBadge'),
  zoomIn: $('zoomIn'),
  zoomOut: $('zoomOut'),
  zoomFit: $('zoomFit'),
  closeImage: $('closeImage'),
  toast: $('toast'),
};

let current = null; // inspected file info
let busy = false;
let imageUrl = null;
let imageBytes = null; // kept so we can zero it on close
let zoom = 0; // 0 = fit, otherwise scale factor

// ------------------------------------------------------------ utilities

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do {
    n /= 1024;
    i++;
  } while (n >= 1024 && i < units.length - 1);
  return `${n.toFixed(n < 10 ? 1 : 0)} ${units[i]}`;
}

let toastTimer;
function toast(msg, kind = 'error') {
  el.toast.textContent = msg;
  el.toast.className = `toast ${kind === 'ok' ? 'ok' : ''}`;
  el.toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.toast.hidden = true), kind === 'ok' ? 3500 : 6000);
}

function setBusy(on, text = '') {
  busy = on;
  for (const b of [el.encryptBtn, el.viewBtn, el.decryptBtn, el.clearFile]) b.disabled = on;
  el.dropzone.style.pointerEvents = on ? 'none' : '';
  if (on) {
    el.toast.hidden = true;
    el.status.hidden = false;
    el.progress.classList.add('indeterminate');
    el.progressBar.style.width = '0';
    el.statusText.textContent = text;
  }
}

function showResult(html) {
  el.status.hidden = false;
  el.progress.classList.remove('indeterminate');
  el.progressBar.style.width = '100%';
  el.statusText.replaceChildren(...html);
}

function revealLink(p, label) {
  const a = document.createElement('a');
  a.textContent = label;
  a.addEventListener('click', () => cryptofyo.reveal(p));
  return a;
}

const OP_LABEL = { encrypt: 'Encrypting', decrypt: 'Decrypting', verify: 'Verifying encrypted copy', erase: 'Erasing original' };
cryptofyo.onProgress(({ op, done, total }) => {
  if (!busy) return;
  const indeterminate = op === 'verify' || op === 'erase' || !total;
  el.progress.classList.toggle('indeterminate', indeterminate);
  if (!indeterminate) el.progressBar.style.width = `${Math.min(100, (done / total) * 100)}%`;
  el.statusText.textContent = indeterminate
    ? `${OP_LABEL[op]}…`
    : `${OP_LABEL[op]}… ${formatBytes(done)} of ${formatBytes(total)}`;
});

// ------------------------------------------------------------ password strength

function strength(pw) {
  if (!pw) return { score: 0, label: '' };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  const bits = pw.length * Math.log2(Math.max(pool, 2));
  if (bits < 40) return { score: 1, label: 'Weak — use a longer password or passphrase', color: 'var(--bad)' };
  if (bits < 65) return { score: 2, label: 'Fair', color: 'var(--warn)' };
  if (bits < 90) return { score: 3, label: 'Good', color: 'var(--ok)' };
  return { score: 4, label: 'Strong', color: 'var(--ok)' };
}

function updatePasswordUi() {
  const s = strength(el.encPassword.value);
  el.meterBar.style.width = `${s.score * 25}%`;
  el.meterBar.style.background = s.color || 'transparent';
  el.meterText.textContent = s.label;
  const mismatch = el.encPassword2.value && el.encPassword2.value !== el.encPassword.value;
  el.encPassword2.classList.toggle('mismatch', Boolean(mismatch));
}
el.encPassword.addEventListener('input', updatePasswordUi);
el.encPassword2.addEventListener('input', updatePasswordUi);

// ------------------------------------------------------------ file loading

async function loadFile(p) {
  if (busy || !p) return;
  try {
    const info = await cryptofyo.inspect(p);
    current = info;
    renderFile();
    // Plain images preview straight away.
    if (!info.encrypted && info.imageMime) await showImage({ path: info.path });
  } catch (err) {
    toast(err.message);
  }
}

function resetForms() {
  el.encPassword.value = '';
  el.encPassword2.value = '';
  el.decPassword.value = '';
  el.eraseOriginal.checked = false;
  updatePasswordUi();
  el.status.hidden = true;
}

function renderFile() {
  resetForms();
  const f = current;
  el.fileCard.hidden = !f;
  el.encryptPanel.hidden = !f || f.encrypted;
  el.unlockPanel.hidden = !f || !f.encrypted;
  el.dropzone.classList.toggle('compact', Boolean(f));
  if (!f) return;

  el.fileName.textContent = f.name;
  el.fileName.title = f.path;
  const ext = f.name.includes('.') ? f.name.split('.').pop().slice(0, 4).toUpperCase() : 'FILE';
  el.fileIcon.textContent = f.encrypted ? '🔒' : ext;
  el.fileIcon.className = `file-icon ${f.encrypted ? 'locked' : f.imageMime ? 'image' : ''}`;

  if (f.encrypted) {
    el.fileDetails.textContent = `${formatBytes(f.size)} · encrypted · ${f.header.algorithmLabel}`;
    el.unlockInfo.textContent = f.isGex6
      ? 'Encrypted image. Enter the password to view it, or restore the original file.'
      : 'Encrypted file. Enter the password to restore the original.';
    el.viewBtn.textContent = f.isGex6 ? 'View image' : 'Decrypt';
    el.decryptBtn.hidden = !f.isGex6;
    el.decPassword.focus();
  } else {
    el.fileDetails.textContent = `${formatBytes(f.size)} · ${f.imageMime ? f.imageMime.replace('image/', '').toUpperCase() + ' image' : 'file'}`;
    const outExt = f.imageMime ? '.gex6' : '.cfyo';
    el.outputNote.textContent = f.imageMime
      ? `Output: ${f.name.replace(/\.[^.]+$/, '')}${outExt} — an encrypted image you can still view here with the password.`
      : `Output: ${f.name.replace(/\.[^.]+$/, '') || f.name}${outExt} in the same folder.`;
    el.eraseHint.textContent = f.imageMime
      ? 'Replace the original image with the .gex6. The encrypted copy is verified first, then the original is overwritten and deleted.'
      : 'After encrypting, the result is verified, then the original is overwritten and deleted.';
    el.encPassword.focus();
  }
}

el.clearFile.addEventListener('click', () => {
  current = null;
  renderFile();
  closeImage();
});

// drop zone + browse
el.dropzone.addEventListener('click', async () => {
  try {
    const p = await cryptofyo.chooseFile();
    if (p) await loadFile(p);
  } catch (err) {
    toast(err.message);
  }
});
el.dropzone.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    el.dropzone.click();
  }
});

// Accept drops anywhere in the window.
let dragDepth = 0;
window.addEventListener('dragenter', (e) => {
  e.preventDefault();
  dragDepth++;
  el.dropzone.classList.add('over');
});
window.addEventListener('dragleave', () => {
  if (--dragDepth <= 0) {
    dragDepth = 0;
    el.dropzone.classList.remove('over');
  }
});
window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', (e) => {
  e.preventDefault();
  dragDepth = 0;
  el.dropzone.classList.remove('over');
  const file = e.dataTransfer?.files?.[0];
  if (file) loadFile(cryptofyo.pathForFile(file));
});

cryptofyo.onFileOpened((p) => loadFile(p));

// ------------------------------------------------------------ encrypt

el.encryptPanel.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (busy || !current) return;
  const password = el.encPassword.value;
  if (password !== el.encPassword2.value) {
    toast('Passwords do not match');
    el.encPassword2.focus();
    return;
  }
  const algorithm = new FormData(el.encryptPanel).get('algorithm');
  const erase = el.eraseOriginal.checked;
  if (erase) {
    const ok = window.confirm(
      `Permanently erase "${current.name}" after encrypting?\n\nIf you forget the password, the file cannot be recovered.`,
    );
    if (!ok) return;
  }

  setBusy(true, 'Deriving key…');
  try {
    const res = await cryptofyo.encrypt({ path: current.path, password, algorithm, erase });
    const encryptedName = res.outPath.split(/[\\/]/).pop();
    const wasImageOnScreen = Boolean(imageUrl);
    current = await cryptofyo.inspect(res.outPath);
    renderFile();
    if (wasImageOnScreen && !res.isImage) closeImage();
    showResult([
      document.createTextNode(`Encrypted → ${encryptedName}${res.erased ? ' · original erased' : ''}. `),
      revealLink(res.outPath, 'Show in folder'),
    ]);
    toast(res.erased ? 'Encrypted and original erased' : 'Encrypted', 'ok');
  } catch (err) {
    el.status.hidden = true;
    toast(err.message);
  } finally {
    setBusy(false);
  }
});

// ------------------------------------------------------------ unlock: view / decrypt

async function doDecryptToFile() {
  if (busy || !current) return;
  const password = el.decPassword.value;
  if (!password) {
    el.decPassword.focus();
    return;
  }
  setBusy(true, 'Deriving key…');
  try {
    const res = await cryptofyo.decrypt({ path: current.path, password });
    showResult([document.createTextNode(`Restored → ${res.outPath.split(/[\\/]/).pop()}. `), revealLink(res.outPath, 'Show in folder')]);
    toast('Decrypted', 'ok');
  } catch (err) {
    el.status.hidden = true;
    toast(err.message);
  } finally {
    setBusy(false);
  }
}

el.unlockPanel.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!current?.isGex6) return doDecryptToFile();
  if (busy) return;
  setBusy(true, 'Deriving key…');
  try {
    await showImage({ path: current.path, password: el.decPassword.value });
    el.status.hidden = true;
  } catch (err) {
    el.status.hidden = true;
    toast(err.message);
  } finally {
    setBusy(false);
  }
});
el.decryptBtn.addEventListener('click', doDecryptToFile);

// ------------------------------------------------------------ viewer

async function showImage(opts) {
  const img = await cryptofyo.openImage(opts);
  closeImage();
  imageBytes = img.data;
  imageUrl = URL.createObjectURL(new Blob([img.data], { type: img.mime }));
  el.image.src = imageUrl;
  el.image.alt = img.name;
  el.image.hidden = false;
  el.emptyViewer.hidden = true;
  el.encBadge.hidden = !img.encrypted;
  el.viewerTitle.textContent = img.name;
  setZoom(0);
  for (const b of [el.zoomIn, el.zoomOut, el.zoomFit, el.closeImage]) b.disabled = false;
}

function closeImage() {
  if (imageUrl) URL.revokeObjectURL(imageUrl);
  if (imageBytes) imageBytes.fill(0);
  imageUrl = null;
  imageBytes = null;
  el.image.removeAttribute('src');
  el.image.hidden = true;
  el.encBadge.hidden = true;
  el.emptyViewer.hidden = false;
  el.viewerTitle.textContent = 'Viewer';
  for (const b of [el.zoomIn, el.zoomOut, el.zoomFit, el.closeImage]) b.disabled = true;
}

function setZoom(z) {
  zoom = z;
  el.stage.classList.toggle('fit', zoom === 0);
  if (zoom === 0) {
    el.image.style.width = '';
    el.zoomFit.textContent = 'Fit';
  } else {
    el.image.style.width = `${Math.round(el.image.naturalWidth * zoom)}px`;
    el.zoomFit.textContent = `${Math.round(zoom * 100)}%`;
  }
}

function currentScale() {
  if (zoom) return zoom;
  return el.image.naturalWidth ? el.image.clientWidth / el.image.naturalWidth : 1;
}

const clampZoom = (z) => Math.min(16, Math.max(0.05, z));
el.zoomIn.addEventListener('click', () => setZoom(clampZoom(currentScale() * 1.25)));
el.zoomOut.addEventListener('click', () => setZoom(clampZoom(currentScale() / 1.25)));
el.zoomFit.addEventListener('click', () => setZoom(zoom === 0 ? 1 : 0));
el.closeImage.addEventListener('click', closeImage);
el.image.addEventListener('dblclick', () => setZoom(zoom === 0 ? 1 : 0));
el.stage.addEventListener(
  'wheel',
  (e) => {
    if (!imageUrl || !(e.ctrlKey || e.metaKey)) return;
    e.preventDefault();
    setZoom(clampZoom(currentScale() * (e.deltaY < 0 ? 1.1 : 1 / 1.1)));
  },
  { passive: false },
);

window.addEventListener('keydown', (e) => {
  if (e.target instanceof HTMLInputElement) return;
  if (!imageUrl) return;
  if (e.key === '+' || e.key === '=') el.zoomIn.click();
  else if (e.key === '-') el.zoomOut.click();
  else if (e.key === '0') setZoom(0);
  else if (e.key === 'Escape') closeImage();
});

renderFile();

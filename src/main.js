'use strict';
const { app, BrowserWindow, ipcMain, dialog, shell } = require('electron');
const fsp = require('node:fs/promises');
const path = require('node:path');

const gex = require('./core/gex');
const { shredFile } = require('./core/shred');

let win = null;
let pendingOpen = null; // file passed via OS "open with" before the window was ready

function createWindow() {
  win = new BrowserWindow({
    width: 1180,
    height: 780,
    minWidth: 860,
    minHeight: 560,
    title: 'cryptofyo',
    backgroundColor: '#0f1115',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      spellcheck: false,
    },
  });
  win.removeMenu?.();
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));

  // Never navigate away or open new windows from the renderer.
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));

  win.webContents.on('did-finish-load', () => {
    if (pendingOpen) {
      win.webContents.send('file:opened', pendingOpen);
      pendingOpen = null;
    }
  });
  win.on('closed', () => (win = null));
}

function openFromOS(filePath) {
  if (!filePath) return;
  if (win && !win.webContents.isLoading()) win.webContents.send('file:opened', filePath);
  else pendingOpen = filePath;
}

function fileArg(argv) {
  return argv.slice(app.isPackaged ? 1 : 2).find((a) => !a.startsWith('-') && /\.(gex6|cfyo|png|jpe?g)$/i.test(a));
}

// --------------------------------------------------------------- IPC

function progressReporter(event, op) {
  let last = 0;
  return (done, total) => {
    const now = Date.now();
    if (now - last < 50 && done < total) return;
    last = now;
    event.sender.send('progress', { op, done, total });
  };
}

function wrap(fn) {
  return async (event, ...args) => {
    try {
      return { ok: true, value: await fn(event, ...args) };
    } catch (err) {
      return { ok: false, error: err.message, code: err.code || 'ERROR' };
    }
  };
}

ipcMain.handle(
  'dialog:open',
  wrap(async () => {
    const res = await dialog.showOpenDialog(win, {
      title: 'Choose a file',
      properties: ['openFile'],
      filters: [
        { name: 'All files', extensions: ['*'] },
        { name: 'Encrypted (gex6, cfyo)', extensions: ['gex6', 'cfyo'] },
        { name: 'Images', extensions: ['jpg', 'jpeg', 'png'] },
      ],
    });
    return res.canceled ? null : res.filePaths[0];
  }),
);

ipcMain.handle(
  'file:inspect',
  wrap(async (_e, filePath) => {
    const stat = await fsp.stat(filePath);
    if (!stat.isFile()) throw new Error('Please choose a file, not a folder');
    const sniff = await gex.sniffFile(filePath);
    const info = {
      path: filePath,
      name: path.basename(filePath),
      dir: path.dirname(filePath),
      size: stat.size,
      encrypted: sniff.encrypted,
      imageMime: sniff.imageMime,
      isGex6: /\.gex6$/i.test(filePath),
    };
    if (sniff.encrypted) info.header = await gex.readHeaderInfo(filePath);
    return info;
  }),
);

ipcMain.handle(
  'crypto:encrypt',
  wrap(async (event, { path: src, password, algorithm, erase }) => {
    const res = await gex.encryptFile(src, password, { algorithm, onProgress: progressReporter(event, 'encrypt') });
    let erased = false;
    if (erase) {
      // Only destroy the original after proving the encrypted copy decrypts byte-for-byte.
      event.sender.send('progress', { op: 'verify', done: 0, total: 1 });
      await gex.verifyFile(res.outPath, password, res.sha256);
      event.sender.send('progress', { op: 'erase', done: 0, total: 1 });
      await shredFile(src);
      erased = true;
    }
    return { outPath: res.outPath, isImage: res.isImage, algorithm: res.algorithm, erased };
  }),
);

ipcMain.handle(
  'crypto:decrypt',
  wrap(async (event, { path: src, password }) => {
    const res = await gex.decryptFile(src, password, { onProgress: progressReporter(event, 'decrypt') });
    return { outPath: res.outPath, name: res.meta.name };
  }),
);

ipcMain.handle(
  'viewer:open',
  wrap(async (event, { path: src, password }) => {
    const sniff = await gex.sniffFile(src);
    if (sniff.encrypted) {
      const { meta, data } = await gex.decryptToBuffer(src, password, {
        maxBytes: 256 * 1024 * 1024,
        onProgress: progressReporter(event, 'decrypt'),
      });
      const mime = gex.detectImageMime(data);
      if (!mime) throw new Error('This encrypted file is not a JPEG or PNG image — use "Decrypt to file" instead');
      return { name: meta.name, mime, data: new Uint8Array(data.buffer, data.byteOffset, data.length), encrypted: true };
    }
    if (!sniff.imageMime) throw new Error('Only JPEG and PNG images can be viewed');
    const data = await fsp.readFile(src);
    return { name: path.basename(src), mime: sniff.imageMime, data: new Uint8Array(data.buffer, data.byteOffset, data.length), encrypted: false };
  }),
);

ipcMain.handle(
  'shell:reveal',
  wrap(async (_e, p) => shell.showItemInFolder(p)),
);

// --------------------------------------------------------------- lifecycle

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', (_e, argv) => {
    if (win) {
      if (win.isMinimized()) win.restore();
      win.focus();
    }
    openFromOS(fileArg(argv));
  });

  // macOS: double-clicking a .gex6 in Finder
  app.on('open-file', (e, p) => {
    e.preventDefault();
    openFromOS(p);
  });

  app.whenReady().then(() => {
    createWindow();
    openFromOS(fileArg(process.argv));
    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });
}

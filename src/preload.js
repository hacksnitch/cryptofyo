'use strict';
const { contextBridge, ipcRenderer, webUtils } = require('electron');

async function call(channel, ...args) {
  const res = await ipcRenderer.invoke(channel, ...args);
  if (!res.ok) {
    const err = new Error(res.error);
    err.code = res.code;
    throw err;
  }
  return res.value;
}

contextBridge.exposeInMainWorld('cryptofyo', {
  platform: process.platform,
  pathForFile: (file) => webUtils.getPathForFile(file),
  chooseFile: () => call('dialog:open'),
  inspect: (p) => call('file:inspect', p),
  encrypt: (opts) => call('crypto:encrypt', opts),
  decrypt: (opts) => call('crypto:decrypt', opts),
  openImage: (opts) => call('viewer:open', opts),
  reveal: (p) => call('shell:reveal', p),
  onProgress: (cb) => ipcRenderer.on('progress', (_e, data) => cb(data)),
  onFileOpened: (cb) => ipcRenderer.on('file:opened', (_e, p) => cb(p)),
});

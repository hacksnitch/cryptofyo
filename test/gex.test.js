'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const gex = require('../src/core/gex');
const { shredFile } = require('../src/core/shred');

// Small scrypt cost keeps the test suite fast.
const FAST = { kdf: { log2N: 10 }, chunkSize: 4096 };
const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

let dir;
test.before(async () => {
  dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'cryptofyo-test-'));
});
test.after(async () => {
  await fsp.rm(dir, { recursive: true, force: true });
});

async function writeTmp(name, data) {
  const p = path.join(dir, name);
  await fsp.writeFile(p, data);
  return p;
}

for (const algorithm of Object.keys(gex.ALGORITHMS)) {
  for (const size of [0, 1, 4000, 4096 * 3, 4096 * 3 + 17, 50000]) {
    test(`${algorithm} round-trips ${size} bytes`, async () => {
      const data = crypto.randomBytes(size);
      const src = await writeTmp(`f-${algorithm}-${size}.bin`, data);
      const enc = await gex.encryptFile(src, 'pässword', { ...FAST, algorithm });
      assert.equal(path.extname(enc.outPath), '.cfyo');
      assert.equal(enc.sha256, crypto.createHash('sha256').update(data).digest('hex'));

      const info = await gex.readHeaderInfo(enc.outPath);
      assert.equal(info.algorithm, algorithm);

      await fsp.rename(src, src + '.orig');
      const dec = await gex.decryptFile(enc.outPath, 'pässword');
      assert.equal(dec.outPath, src);
      assert.deepEqual(await fsp.readFile(dec.outPath), data);
      await gex.verifyFile(enc.outPath, 'pässword', enc.sha256);
    });
  }
}

test('PNG becomes .gex6 and opens in memory', async () => {
  const data = Buffer.concat([PNG_SIG, crypto.randomBytes(10000)]);
  const src = await writeTmp('photo.png', data);
  const enc = await gex.encryptFile(src, 'pw', FAST);
  assert.equal(path.basename(enc.outPath), 'photo.gex6');
  assert.equal(enc.isImage, true);
  const { meta, data: out } = await gex.decryptToBuffer(enc.outPath, 'pw');
  assert.equal(meta.mime, 'image/png');
  assert.equal(meta.name, 'photo.png');
  assert.deepEqual(out, data);
});

test('JPEG is detected by content, not extension', async () => {
  const data = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), crypto.randomBytes(100)]);
  const src = await writeTmp('noext', data);
  const enc = await gex.encryptFile(src, 'pw', FAST);
  assert.equal(path.extname(enc.outPath), '.gex6');
});

test('wrong password is rejected and leaves no output', async () => {
  const src = await writeTmp('secret.txt', 'hello');
  const enc = await gex.encryptFile(src, 'right', FAST);
  const before = await fsp.readdir(dir);
  await assert.rejects(gex.decryptFile(enc.outPath, 'wrong', { outDir: dir }), { code: 'AUTH_FAILED' });
  assert.deepEqual(await fsp.readdir(dir), before);
});

test('tampering, truncation and appended data are detected', async () => {
  const src = await writeTmp('t.bin', crypto.randomBytes(4096 * 2 + 5));
  const enc = await gex.encryptFile(src, 'pw', FAST);
  const orig = await fsp.readFile(enc.outPath);

  const cases = {
    flippedBody: (() => { const b = Buffer.from(orig); b[gex.HEADER_LEN + 10] ^= 1; return b; })(),
    flippedHeader: (() => { const b = Buffer.from(orig); b[20] ^= 1; return b; })(),
    truncatedAtChunk: orig.subarray(0, gex.HEADER_LEN + (4096 + 16) * 2),
    truncatedMid: orig.subarray(0, orig.length - 3),
    appended: Buffer.concat([orig, Buffer.alloc(32)]),
  };
  for (const [name, bytes] of Object.entries(cases)) {
    const p = await writeTmp(`tampered-${name}.cfyo`, bytes);
    await assert.rejects(gex.decryptToBuffer(p, 'pw'), (err) => err instanceof gex.GexError, name);
  }
});

test('refuses to double-encrypt and requires a password', async () => {
  const src = await writeTmp('d.txt', 'x');
  const enc = await gex.encryptFile(src, 'pw', FAST);
  await assert.rejects(gex.encryptFile(enc.outPath, 'pw', FAST), { code: 'ALREADY_ENCRYPTED' });
  await assert.rejects(gex.encryptFile(src, '', FAST), { code: 'NO_PASSWORD' });
});

test('does not overwrite existing outputs', async () => {
  const src = await writeTmp('dup.txt', 'x');
  const a = await gex.encryptFile(src, 'pw', FAST);
  const b = await gex.encryptFile(src, 'pw', FAST);
  assert.notEqual(a.outPath, b.outPath);
  assert.equal(path.basename(b.outPath), 'dup (1).cfyo');
});

test('shredFile removes the file', async () => {
  const p = await writeTmp('shred.bin', crypto.randomBytes(3 * 1024 * 1024 + 7));
  await shredFile(p);
  assert.equal(fs.existsSync(p), false);
});

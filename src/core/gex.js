'use strict';
/**
 * GEX container format (v1) — used for both `.gex6` (encrypted JPEG/PNG)
 * and `.cfyo` (any other encrypted file).
 *
 * Header (40 bytes, authenticated as AAD on every chunk):
 *   0   4  magic "GEX6"
 *   4   1  format version (1)
 *   5   1  algorithm id (1 = AES-256-GCM, 2 = ChaCha20-Poly1305)
 *   6   1  kdf id (1 = scrypt)
 *   7   1  scrypt log2(N)
 *   8   1  scrypt r
 *   9   1  scrypt p
 *   10  2  reserved (0)
 *   12  4  chunk size, uint32 BE
 *   16 16  salt
 *   32  7  nonce prefix (random)
 *   39  1  reserved (0)
 *
 * Body: the plaintext stream is chunked and each chunk is sealed separately
 * (STREAM construction). Chunk nonce = prefix(7) || counter u32 BE (4) || final flag (1),
 * which detects reordering, truncation and appended data.
 *
 * Plaintext stream = u32 BE metadata length || metadata JSON || file bytes.
 * Metadata (original name, MIME type, size) is therefore encrypted too.
 */

const crypto = require('node:crypto');
const fsp = require('node:fs/promises');
const path = require('node:path');

const MAGIC = Buffer.from('GEX6', 'ascii');
const VERSION = 1;
const HEADER_LEN = 40;
const TAG_LEN = 16;
const NONCE_PREFIX_LEN = 7;
const DEFAULT_CHUNK = 1024 * 1024;

const ALGORITHMS = {
  'chacha20-poly1305': { id: 2, label: 'ChaCha20-Poly1305', node: 'chacha20-poly1305' },
  'aes-256-gcm': { id: 1, label: 'AES-256-GCM', node: 'aes-256-gcm' },
};
const ALG_BY_ID = Object.fromEntries(Object.entries(ALGORITHMS).map(([k, v]) => [v.id, k]));

const KDF_SCRYPT = 1;
const DEFAULT_KDF = { log2N: 17, r: 8, p: 1 };

class GexError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

// ---------------------------------------------------------------- helpers

function detectImageMime(buf) {
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    return 'image/png';
  }
  return null;
}

async function sniffFile(filePath) {
  const fh = await fsp.open(filePath, 'r');
  try {
    const buf = Buffer.alloc(16);
    const { bytesRead } = await fh.read(buf, 0, 16, 0);
    const head = buf.subarray(0, bytesRead);
    return {
      encrypted: bytesRead >= 5 && head.subarray(0, 4).equals(MAGIC),
      imageMime: detectImageMime(head),
    };
  } finally {
    await fh.close();
  }
}

function deriveKey(password, salt, { log2N, r, p }) {
  if (typeof password !== 'string' || password.length === 0) {
    return Promise.reject(new GexError('Password is required', 'NO_PASSWORD'));
  }
  const N = 2 ** log2N;
  return new Promise((resolve, reject) => {
    crypto.scrypt(password.normalize('NFC'), salt, 32, { N, r, p, maxmem: 256 * N * r + 64 * 1024 * 1024 }, (err, key) =>
      err ? reject(err) : resolve(key),
    );
  });
}

function buildHeader({ algId, kdf, chunkSize, salt, noncePrefix }) {
  const h = Buffer.alloc(HEADER_LEN);
  MAGIC.copy(h, 0);
  h[4] = VERSION;
  h[5] = algId;
  h[6] = KDF_SCRYPT;
  h[7] = kdf.log2N;
  h[8] = kdf.r;
  h[9] = kdf.p;
  h.writeUInt32BE(chunkSize, 12);
  salt.copy(h, 16);
  noncePrefix.copy(h, 32);
  return h;
}

function parseHeader(h) {
  if (h.length < HEADER_LEN || !h.subarray(0, 4).equals(MAGIC)) {
    throw new GexError('Not a cryptofyo encrypted file', 'BAD_MAGIC');
  }
  if (h[4] !== VERSION) throw new GexError(`Unsupported format version ${h[4]}`, 'BAD_VERSION');
  const alg = ALG_BY_ID[h[5]];
  if (!alg) throw new GexError(`Unknown algorithm id ${h[5]}`, 'BAD_ALG');
  if (h[6] !== KDF_SCRYPT) throw new GexError(`Unknown KDF id ${h[6]}`, 'BAD_KDF');
  const kdf = { log2N: h[7], r: h[8], p: h[9] };
  if (kdf.log2N < 10 || kdf.log2N > 22 || kdf.r < 1 || kdf.r > 32 || kdf.p < 1 || kdf.p > 16) {
    throw new GexError('KDF parameters out of range', 'BAD_KDF');
  }
  const chunkSize = h.readUInt32BE(12);
  if (chunkSize < 1024 || chunkSize > 64 * 1024 * 1024) throw new GexError('Invalid chunk size', 'BAD_CHUNK');
  return {
    alg,
    kdf,
    chunkSize,
    salt: Buffer.from(h.subarray(16, 32)),
    noncePrefix: Buffer.from(h.subarray(32, 32 + NONCE_PREFIX_LEN)),
    header: Buffer.from(h.subarray(0, HEADER_LEN)),
  };
}

function chunkNonce(prefix, counter, final) {
  const n = Buffer.alloc(12);
  prefix.copy(n, 0);
  n.writeUInt32BE(counter, NONCE_PREFIX_LEN);
  n[11] = final ? 1 : 0;
  return n;
}

function seal(alg, key, nonce, aad, plaintext) {
  const c = crypto.createCipheriv(ALGORITHMS[alg].node, key, nonce, { authTagLength: TAG_LEN });
  c.setAAD(aad);
  return Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
}

function open(alg, key, nonce, aad, sealed) {
  if (sealed.length < TAG_LEN) throw new GexError('File is truncated or corrupted', 'CORRUPT');
  const d = crypto.createDecipheriv(ALGORITHMS[alg].node, key, nonce, { authTagLength: TAG_LEN });
  d.setAAD(aad);
  d.setAuthTag(sealed.subarray(sealed.length - TAG_LEN));
  try {
    return Buffer.concat([d.update(sealed.subarray(0, sealed.length - TAG_LEN)), d.final()]);
  } catch {
    throw new GexError('Wrong password, or the file has been tampered with / corrupted', 'AUTH_FAILED');
  }
}

async function readFully(fh, buf, position) {
  let off = 0;
  while (off < buf.length) {
    const { bytesRead } = await fh.read(buf, off, buf.length - off, position + off);
    if (bytesRead === 0) break;
    off += bytesRead;
  }
  return off;
}

async function writeFully(fh, buf) {
  let off = 0;
  while (off < buf.length) {
    const { bytesWritten } = await fh.write(buf, off, buf.length - off);
    off += bytesWritten;
  }
}

/** Write to `<dest>.partial`, then rename into place only once complete. */
async function withAtomicOutput(dest, fn) {
  const tmp = `${dest}.${crypto.randomBytes(4).toString('hex')}.partial`;
  const fh = await fsp.open(tmp, 'wx', 0o600);
  try {
    await fn(fh);
    await fh.sync();
    await fh.close();
    await fsp.rename(tmp, dest);
  } catch (err) {
    await fh.close().catch(() => {});
    await fsp.rm(tmp, { force: true });
    throw err;
  }
}

async function uniquePath(p) {
  const { dir, name, ext } = path.parse(p);
  for (let i = 0; ; i++) {
    const candidate = i === 0 ? p : path.join(dir, `${name} (${i})${ext}`);
    try {
      await fsp.access(candidate);
    } catch {
      return candidate;
    }
  }
}

// ---------------------------------------------------------------- encrypt

/**
 * Encrypt `srcPath`. JPEG/PNG inputs become `.gex6`; everything else `.cfyo`.
 * Returns { outPath, sha256 (hex digest of the original bytes), ... }.
 */
async function encryptFile(srcPath, password, opts = {}) {
  const alg = opts.algorithm || 'chacha20-poly1305';
  if (!ALGORITHMS[alg]) throw new GexError(`Unsupported algorithm ${alg}`, 'BAD_ALG');
  const kdf = { ...DEFAULT_KDF, ...(opts.kdf || {}) };
  const chunkSize = opts.chunkSize || DEFAULT_CHUNK;
  const onProgress = opts.onProgress || (() => {});

  const stat = await fsp.stat(srcPath);
  if (!stat.isFile()) throw new GexError('Not a regular file', 'NOT_FILE');
  const sniff = await sniffFile(srcPath);
  if (sniff.encrypted) throw new GexError('This file is already encrypted', 'ALREADY_ENCRYPTED');

  const isImage = Boolean(sniff.imageMime);
  const meta = Buffer.from(
    JSON.stringify({
      name: path.basename(srcPath),
      mime: sniff.imageMime || 'application/octet-stream',
      size: stat.size,
      mtime: stat.mtimeMs,
    }),
    'utf8',
  );
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(meta.length);
  const preamble = Buffer.concat([prefix, meta]);
  const totalPlain = preamble.length + stat.size;
  const chunkCount = Math.max(1, Math.ceil(totalPlain / chunkSize));
  if (chunkCount > 0xffffffff) throw new GexError('File too large', 'TOO_LARGE');

  const salt = crypto.randomBytes(16);
  const noncePrefix = crypto.randomBytes(NONCE_PREFIX_LEN);
  const header = buildHeader({ algId: ALGORITHMS[alg].id, kdf, chunkSize, salt, noncePrefix });
  const key = await deriveKey(password, salt, kdf);

  const ext = isImage ? '.gex6' : '.cfyo';
  const { dir, name } = path.parse(srcPath);
  const outPath = opts.outPath || (await uniquePath(path.join(opts.outDir || dir, name + ext)));

  const hash = crypto.createHash('sha256');
  const src = await fsp.open(srcPath, 'r');
  try {
    await withAtomicOutput(outPath, async (out) => {
      await writeFully(out, header);
      let filePos = 0;
      let pending = preamble; // bytes carried into the first chunk
      for (let i = 0; i < chunkCount; i++) {
        const want = Math.min(chunkSize, totalPlain - i * chunkSize);
        const fromFile = want - pending.length;
        const buf = Buffer.alloc(fromFile);
        const got = await readFully(src, buf, filePos);
        if (got !== fromFile) throw new GexError('Source file changed while encrypting', 'SOURCE_CHANGED');
        filePos += got;
        hash.update(buf);
        const plain = pending.length ? Buffer.concat([pending, buf]) : buf;
        pending = Buffer.alloc(0);
        const final = i === chunkCount - 1;
        await writeFully(out, seal(alg, key, chunkNonce(noncePrefix, i, final), header, plain));
        onProgress(filePos, stat.size);
      }
    });
  } finally {
    await src.close();
  }
  key.fill(0);
  return { outPath, isImage, algorithm: alg, size: stat.size, sha256: hash.digest('hex') };
}

// ---------------------------------------------------------------- decrypt

/**
 * Low-level decryption driver. Calls `sink(chunkOfFileBytes)` for each
 * authenticated chunk, after the metadata has been parsed and passed to
 * `onMeta`. Nothing is passed to sink until its chunk authenticates.
 */
async function decryptStream(srcPath, password, { onMeta, sink, onProgress = () => {} }) {
  const fh = await fsp.open(srcPath, 'r');
  try {
    const { size } = await fh.stat();
    const hbuf = Buffer.alloc(HEADER_LEN);
    if ((await readFully(fh, hbuf, 0)) !== HEADER_LEN) throw new GexError('Not a cryptofyo encrypted file', 'BAD_MAGIC');
    const h = parseHeader(hbuf);
    const sealedChunk = h.chunkSize + TAG_LEN;
    const bodyLen = size - HEADER_LEN;
    if (bodyLen < TAG_LEN) throw new GexError('File is truncated or corrupted', 'CORRUPT');
    const chunkCount = Math.ceil(bodyLen / sealedChunk);
    const key = await deriveKey(password, h.salt, h.kdf);

    let meta = null;
    let metaBuf = Buffer.alloc(0);
    let metaLen = -1;
    let written = 0;
    try {
      for (let i = 0; i < chunkCount; i++) {
        const len = Math.min(sealedChunk, bodyLen - i * sealedChunk);
        const sealed = Buffer.alloc(len);
        await readFully(fh, sealed, HEADER_LEN + i * sealedChunk);
        let plain = open(h.alg, key, chunkNonce(h.noncePrefix, i, i === chunkCount - 1), h.header, sealed);

        if (!meta) {
          metaBuf = Buffer.concat([metaBuf, plain]);
          if (metaLen < 0 && metaBuf.length >= 4) {
            metaLen = metaBuf.readUInt32BE(0);
            if (metaLen > 64 * 1024) throw new GexError('Corrupt metadata', 'CORRUPT');
          }
          if (metaLen < 0 || metaBuf.length < 4 + metaLen) continue;
          meta = JSON.parse(metaBuf.subarray(4, 4 + metaLen).toString('utf8'));
          await onMeta?.(meta, h);
          plain = metaBuf.subarray(4 + metaLen);
          metaBuf = null;
        }
        if (plain.length) {
          await sink(plain);
          written += plain.length;
          onProgress(written, meta.size);
        }
      }
    } finally {
      key.fill(0);
    }
    if (!meta) throw new GexError('Corrupt metadata', 'CORRUPT');
    if (written !== meta.size) throw new GexError('Decrypted size does not match', 'CORRUPT');
    return { meta, algorithm: h.alg };
  } finally {
    await fh.close();
  }
}

/** Read only the authenticated metadata (requires the password). */
async function readHeaderInfo(srcPath) {
  const fh = await fsp.open(srcPath, 'r');
  try {
    const hbuf = Buffer.alloc(HEADER_LEN);
    await readFully(fh, hbuf, 0);
    const h = parseHeader(hbuf);
    return { algorithm: h.alg, algorithmLabel: ALGORITHMS[h.alg].label, kdf: h.kdf, chunkSize: h.chunkSize };
  } finally {
    await fh.close();
  }
}

/** Decrypt fully into memory (used by the image viewer). */
async function decryptToBuffer(srcPath, password, { maxBytes = 512 * 1024 * 1024, onProgress } = {}) {
  const parts = [];
  const res = await decryptStream(srcPath, password, {
    onProgress,
    onMeta: (meta) => {
      if (meta.size > maxBytes) throw new GexError('File too large to open in the viewer', 'TOO_LARGE');
    },
    sink: (b) => parts.push(b),
  });
  return { ...res, data: Buffer.concat(parts) };
}

/** Decrypt to disk, restoring the original file name. Output appears only if fully authenticated. */
async function decryptFile(srcPath, password, opts = {}) {
  const outDir = opts.outDir || path.dirname(srcPath);
  const tmp = path.join(outDir, `.cryptofyo-${crypto.randomBytes(6).toString('hex')}.partial`);
  const out = await fsp.open(tmp, 'wx', 0o600);
  let result;
  try {
    result = await decryptStream(srcPath, password, { onProgress: opts.onProgress, sink: (b) => writeFully(out, b) });
    await out.sync();
    await out.close();
  } catch (err) {
    await out.close().catch(() => {});
    await fsp.rm(tmp, { force: true });
    throw err;
  }
  const safeName = path.basename(String(result.meta.name || '')).replace(/[\0/\\:]/g, '_') || 'decrypted';
  const outPath = opts.outPath || (await uniquePath(path.join(outDir, safeName)));
  await fsp.rename(tmp, outPath);
  if (result.meta.mtime) {
    const t = new Date(result.meta.mtime);
    await fsp.utimes(outPath, t, t).catch(() => {});
  }
  return { ...result, outPath };
}

/** Verify an encrypted file decrypts and matches the given SHA-256 (hex). */
async function verifyFile(srcPath, password, expectedSha256) {
  const hash = crypto.createHash('sha256');
  await decryptStream(srcPath, password, { sink: (b) => hash.update(b) });
  const actual = hash.digest('hex');
  if (expectedSha256 && actual !== expectedSha256) throw new GexError('Verification failed', 'VERIFY_FAILED');
  return actual;
}

module.exports = {
  ALGORITHMS,
  GexError,
  HEADER_LEN,
  encryptFile,
  decryptFile,
  decryptToBuffer,
  verifyFile,
  readHeaderInfo,
  sniffFile,
  detectImageMime,
};

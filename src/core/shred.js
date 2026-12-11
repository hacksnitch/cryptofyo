'use strict';
/**
 * Best-effort secure deletion: overwrite the file contents with random bytes,
 * flush to disk, rename to a random name (hides the original file name in the
 * directory entry), then unlink.
 *
 * Caveat: on SSDs (wear levelling, TRIM) and copy-on-write filesystems such as
 * APFS, overwriting in place is not guaranteed to destroy every physical copy.
 * Full-disk encryption (FileVault / BitLocker) is the real protection there.
 */

const crypto = require('node:crypto');
const fsp = require('node:fs/promises');
const path = require('node:path');

const BLOCK = 1024 * 1024;

async function shredFile(filePath, { passes = 1 } = {}) {
  const stat = await fsp.stat(filePath);
  if (!stat.isFile()) throw new Error('Not a regular file');

  const fh = await fsp.open(filePath, 'r+');
  try {
    const buf = Buffer.alloc(BLOCK);
    for (let pass = 0; pass < passes; pass++) {
      for (let pos = 0; pos < stat.size; pos += BLOCK) {
        const len = Math.min(BLOCK, stat.size - pos);
        crypto.randomFillSync(buf, 0, len);
        await fh.write(buf, 0, len, pos);
      }
      await fh.sync();
    }
    await fh.truncate(0);
    await fh.sync();
  } finally {
    await fh.close();
  }

  const scrambled = path.join(path.dirname(filePath), crypto.randomBytes(8).toString('hex'));
  await fsp.rename(filePath, scrambled);
  await fsp.unlink(scrambled);
}

module.exports = { shredFile };

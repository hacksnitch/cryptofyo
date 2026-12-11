# cryptofyo

Desktop app (macOS + Windows, built with Electron) that encrypts any file with a password and includes a viewer for encrypted JPEG/PNG images.

- **Two algorithms:** ChaCha20-Poly1305 (fast on any CPU) and AES-256-GCM (the standard, hardware-accelerated). Both are authenticated: a wrong password or any tampering is detected.
- **`.gex6`:** JPEG/PNG images encrypt to `.gex6`. Open one in the app, enter the password, and the image is decrypted **in memory only** for viewing. Nothing is written back to disk.
- **`.cfyo`:** any other file encrypts to `.cfyo`, and "Decrypt" restores the original name and contents.
- **Erase original (optional):** after encrypting, the app first verifies the encrypted copy decrypts byte-for-byte. Only then does it overwrite the original with random data and delete it.
- The viewer also opens plain JPEG/PNG files and supports zoom (buttons, `+`/`-`/`0`, Ctrl/⌘ + scroll, double-click).

## Run

```bash
npm install
npm start
```

## Test

```bash
npm test
```

## Build installers

```bash
npm run dist:mac   # .dmg + .zip  (run on macOS)
npm run dist:win   # NSIS installer + portable .exe (best run on Windows)
```

The output goes to `dist/`. Installed builds register `.gex6` and `.cfyo` with the OS, so double-clicking one opens it in cryptofyo.

## File format (v1)

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `GEX6` |
| 4 | 1 | version (1) |
| 5 | 1 | algorithm: 1 = AES-256-GCM, 2 = ChaCha20-Poly1305 |
| 6 | 1 | KDF: 1 = scrypt |
| 7–9 | 3 | scrypt log2(N), r, p (default 17, 8, 1) |
| 12 | 4 | chunk size (default 1 MiB) |
| 16 | 16 | salt |
| 32 | 7 | nonce prefix |

The body is encrypted in chunks using the STREAM construction. Each chunk has nonce = `prefix ‖ counter ‖ final-flag` and uses the 40-byte header as associated data. This makes reordering, truncation and appended data all detectable. The plaintext stream begins with a length-prefixed JSON metadata block (original name, MIME type, size, mtime), so file names are encrypted too.

## Security notes

- There is **no password recovery**. If you lose the password, you lose the file.
- On SSDs and copy-on-write filesystems (APFS), overwriting a file in place can't guarantee that every physical copy is destroyed. Turn on FileVault or BitLocker for full protection.
- Decrypting to a file writes plaintext to disk (it lands only after the whole file authenticates). "View image" does not write to disk.

## Layout

```
src/core/gex.js     encryption format, encrypt/decrypt/verify (pure Node, unit-tested)
src/core/shred.js   best-effort secure delete
src/main.js         Electron main process + IPC
src/preload.js      minimal, context-isolated bridge
src/renderer/       UI (vanilla HTML/CSS/JS, strict CSP)
test/               node:test suite
```

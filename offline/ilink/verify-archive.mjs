import { execFile } from 'node:child_process';
import { lstat, mkdtemp, realpath, rm, rmdir, writeFile } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { selectedOriginalBytes } from './attachment-limits.mjs';

const run = promisify(execFile);
export const maxApkBytes = selectedOriginalBytes;

export function createPinnedArchiveVerifier({ java, apksignerJar, spoolRoot, expectedSignerSha256 }) {
  if (![java, apksignerJar, spoolRoot].every(path => typeof path === 'string' && isAbsolute(path)) ||
      typeof expectedSignerSha256 !== 'string' || !/^[a-f0-9]{64}$(?![\s\S])/u.test(expectedSignerSha256)) {
    throw new Error('Pinned archive verifier unavailable');
  }
  return async function verify(bytes) {
    if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > maxApkBytes) return false;
    const root = await lstat(spoolRoot);
    if (!root.isDirectory() || resolve(await realpath(spoolRoot)) !== resolve(spoolRoot) ||
        (process.getuid && (root.uid !== process.getuid() || (root.mode & 0o077) !== 0))) {
      throw new Error('Private verification directory unavailable');
    }
    const dir = await mkdtemp(join(spoolRoot, 'verify-'));
    const file = join(dir, 'original.apk');
    try {
      await writeFile(file, bytes, { mode: 0o600, flag: 'wx' });
      let stdout;
      try {
        const env = { LANG: 'C', LC_ALL: 'C' };
        for (const name of ['SystemRoot', 'WINDIR', 'TMPDIR', 'TEMP', 'TMP']) {
          if (process.env[name]) env[name] = process.env[name];
        }
        ({ stdout } = await run(java, ['-Duser.language=en', '-Duser.country=US', '-jar', apksignerJar,
          'verify', '--verbose', '--print-certs', file], { env, windowsHide: true, timeout: 30_000, maxBuffer: 65536 }));
      } catch (error) {
        if (typeof error.code === 'number' && !error.killed) return false;
        throw new Error('Archive verification tool unavailable');
      }
      const lines = stdout.split(/\r?\n/u);
      const signers = lines.filter(line => /^Signer #\d+ certificate SHA-256 digest: /u.test(line));
      return lines.includes('Verified using v2 scheme (APK Signature Scheme v2): true') &&
        signers.length === 1 && signers[0] === 'Signer #1 certificate SHA-256 digest: ' + expectedSignerSha256;
    } finally {
      await rm(file, { force: true });
      await rmdir(dir);
    }
  };
}

import { execFile } from 'node:child_process';
import { lstat, mkdtemp, realpath, rm, rmdir, writeFile } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { selectedOriginalBytes } from './attachment-limits.mjs';

const run = promisify(execFile);
export const maxApkBytes = selectedOriginalBytes;

const signerDigest = value => typeof value === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value);

export function createPinnedArchiveVerifier({ java, apksignerJar, spoolRoot, expectedSignerSha256,
  additionalSignerSha256s = [], allowV3 = false }) {
  if (![java, apksignerJar, spoolRoot].every(path => typeof path === 'string' && isAbsolute(path)) ||
      !signerDigest(expectedSignerSha256) || !Array.isArray(additionalSignerSha256s) ||
      !additionalSignerSha256s.every(signerDigest)) {
    throw new Error('Pinned archive verifier unavailable');
  }
  const trusted = new Set([expectedSignerSha256, ...additionalSignerSha256s].map(value =>
    'Signer #1 certificate SHA-256 digest: ' + value));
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
      return (lines.includes('Verified using v2 scheme (APK Signature Scheme v2): true') ||
        allowV3 === true && lines.includes('Verified using v3 scheme (APK Signature Scheme v3): true')) &&
        signers.length === 1 && trusted.has(signers[0]);
    } finally {
      await rm(file, { force: true });
      await rmdir(dir);
    }
  };
}

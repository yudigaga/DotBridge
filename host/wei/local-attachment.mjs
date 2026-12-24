import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdtemp, open, readFile, realpath, rename, rmdir, unlink } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { eventArtifactBytes } from '../../offline/ilink/attachment-limits.mjs';
import { isAttachmentLookup } from '../personal-attachment-original.mjs';
import { matchesKeys } from '../../src/http.js';
import { commonAttachmentType } from '../../offline/ilink/attachment-types.mjs';

const routeFields = ['hostId', 'projectId', 'threadId'];
const lookupFields = ['eventId', 'attachmentId'];
const fileFields = ['name', 'byteCount', 'sha256'];
const selectionFields = [...lookupFields, ...routeFields, ...fileFields, 'expiresAt'];
const identityFields = ['dev', 'ino'];
const fileStateFields = [...identityFields, 'size', 'mtimeNs', 'ctimeNs'];
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const same = (left, right, fields) => fields.every(key => left[key] === right[key]);

async function approvedRoot(root) {
  const info = await lstat(root);
  if (!info.isDirectory() || info.isSymbolicLink() || relative(root, await realpath(root))) return null;
  if (typeof process.geteuid === 'function' && (info.uid !== process.geteuid() || (info.mode & 0o077) !== 0)) return null;
  return info;
}

async function approvedFile(path, byteCount) {
  const info = await lstat(path, { bigint: true });
  if (!info.isFile() || info.isSymbolicLink() || info.size !== BigInt(byteCount) || relative(path, await realpath(path))) return null;
  if (typeof process.geteuid === 'function' && (info.uid !== BigInt(process.geteuid()) || (info.mode & 0o077n) !== 0n)) return null;
  return info;
}

async function exists(path) {
  try {
    await lstat(path);
    return true;
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
}

function attachmentExtension({ name, byteCount, sha256: expected }) {
  if (!Number.isSafeInteger(byteCount) || byteCount < 1 || byteCount > eventArtifactBytes ||
      typeof expected !== 'string' || expected.length !== 64 || !/^[a-f0-9]{64}$/u.test(expected)) return null;
  return commonAttachmentType(name)?.extension ?? null;
}

function attachmentLocation(root, lookup, extension) {
  const destination = join(root, sha256(JSON.stringify(lookupFields.map(key => lookup[key]))));
  return { destination, child: 'original' + extension };
}

// The installed project host supplies the route, private directory and current authorization.
function createLocalAttachmentHost(directory, target, readApproval, now) {
  if (typeof directory !== 'string' || !isAbsolute(directory) ||
      (process.platform === 'win32' && !/^[A-Za-z]:[\\/]/u.test(directory)) ||
      !matchesKeys(target, routeFields) || !routeFields.every(key => identifier(target[key])) ||
      typeof readApproval !== 'function' || typeof now !== 'function') throw new TypeError('Local project attachment host unavailable');
  const root = resolve(directory);
  const route = Object.freeze({ ...target });

  async function current(lookup, file, signal) {
    if (signal?.aborted) return null;
    const found = await readApproval(lookup, { signal });
    if (!matchesKeys(found, selectionFields)) return null;
    const approval = Object.freeze({ ...found });
    const at = now();
    return !signal?.aborted && same(approval, lookup, lookupFields) && same(approval, route, routeFields) &&
      same(approval, file, fileFields) && Number.isSafeInteger(at) && at > 0 &&
      Number.isSafeInteger(approval.expiresAt) && at < approval.expiresAt ? approval : null;
  }
  return { root, current };
}

export function createHostLocalAttachmentWriter({ enabled = false, directory, target, readApproval, now = Date.now } = {}) {
  if (enabled !== true) return async () => null;
  const { root, current } = createLocalAttachmentHost(directory, target, readApproval, now);
  return async (input, file, { signal } = {}) => {
    if (!isAttachmentLookup(input) || !matchesKeys(file, [...fileFields, 'bytes'])) return null;
    const { name, byteCount, sha256: expected } = file;
    const extension = attachmentExtension(file);
    if (!extension || !(file.bytes instanceof Uint8Array) || file.bytes.byteLength !== byteCount || signal?.aborted) return null;
    const lookup = Object.freeze({ ...input });
    const metadata = Object.freeze({ name, byteCount, sha256: expected });
    const { destination, child } = attachmentLocation(root, lookup, extension);
    let staging;
    let bytes;
    let readBack;
    try {
      const originalRoot = await approvedRoot(root);
      const approval = originalRoot && await current(lookup, metadata, signal);
      if (!approval || await exists(destination)) return null;
      bytes = Buffer.from(file.bytes);
      if (sha256(bytes) !== expected) return null;
      staging = await mkdtemp(join(root, '.attachment-'));
      const tempFile = join(staging, child);
      const writer = await open(tempFile, 'wx', 0o600);
      try {
        await writer.writeFile(bytes);
        await writer.sync();
      } finally { await writer.close(); }
      readBack = await readFile(tempFile, { signal });
      if (readBack.length !== byteCount || sha256(readBack) !== expected) return null;
      const retainedApproval = await current(lookup, metadata, signal);
      const retainedRoot = await approvedRoot(root);
      if (!retainedApproval || !same(retainedApproval, approval, selectionFields) ||
          !retainedRoot || !same(retainedRoot, originalRoot, identityFields) ||
          !await approvedRoot(staging) || signal?.aborted) return null;

      // A completed destination already contains its file, so rename cannot replace it.
      await rename(staging, destination);
      staging = undefined;
      return Object.freeze({ path: join(destination, child), ...metadata });
    } catch { return null; }
    finally {
      bytes?.fill(0);
      readBack?.fill(0);
      if (staging) {
        await unlink(join(staging, child)).catch(() => {});
        await rmdir(staging).catch(() => {});
      }
    }
  };
}

export function createHostLocalAttachmentReceiptReader({ enabled = false, directory, target, readApproval, now = Date.now } = {}) {
  if (enabled !== true) return async () => null;
  const { root, current } = createLocalAttachmentHost(directory, target, readApproval, now);
  return async (input, file, { signal } = {}) => {
    if (!isAttachmentLookup(input) || !matchesKeys(file, fileFields) || signal?.aborted) return null;
    const extension = attachmentExtension(file);
    if (!extension) return null;
    const lookup = Object.freeze({ ...input });
    const metadata = Object.freeze({ ...file });
    const { destination, child } = attachmentLocation(root, lookup, extension);
    const path = join(destination, child);
    let handle;
    let buffer;
    try {
      const originalRoot = await approvedRoot(root);
      const approval = originalRoot && await current(lookup, metadata, signal);
      if (!approval) return null;
      const originalDirectory = await approvedRoot(destination);
      const originalFile = originalDirectory && await approvedFile(path, metadata.byteCount);
      if (!originalFile || signal?.aborted) return null;
      const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
      handle = await open(path, flags);
      const opened = await handle.stat({ bigint: true });
      if (!opened.isFile() || !same(opened, originalFile, fileStateFields)) return null;

      const hash = createHash('sha256');
      const limit = metadata.byteCount + 1;
      buffer = Buffer.alloc(Math.min(limit, 64 * 1024));
      let offset = 0;
      while (offset < limit) {
        if (signal?.aborted) return null;
        const { bytesRead } = await handle.read(buffer, 0, Math.min(limit - offset, buffer.length), offset);
        if (bytesRead === 0) break;
        hash.update(buffer.subarray(0, bytesRead));
        offset += bytesRead;
      }
      if (offset !== metadata.byteCount || hash.digest('hex') !== metadata.sha256) return null;

      const retainedApproval = await current(lookup, metadata, signal);
      const retainedRoot = await approvedRoot(root);
      const retainedDirectory = await approvedRoot(destination);
      const retainedFile = retainedDirectory && await approvedFile(path, metadata.byteCount);
      const afterRead = await handle.stat({ bigint: true });
      await handle.close();
      handle = undefined;
      const at = now();
      if (!retainedApproval || !same(retainedApproval, approval, selectionFields) ||
          !retainedRoot || !same(retainedRoot, originalRoot, identityFields) ||
          !retainedDirectory || !same(retainedDirectory, originalDirectory, identityFields) ||
          !retainedFile || !same(retainedFile, originalFile, fileStateFields) ||
          !same(afterRead, originalFile, fileStateFields) || signal?.aborted ||
          !Number.isSafeInteger(at) || at <= 0 || at >= retainedApproval.expiresAt) return null;
      return Object.freeze({ path, ...metadata });
    } catch { return null; }
    finally {
      buffer?.fill(0);
      if (handle) await handle.close().catch(() => {});
    }
  };
}

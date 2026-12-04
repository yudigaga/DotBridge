import { constants } from 'node:fs';
import { lstat, open, readFile, realpath } from 'node:fs/promises';
import { dirname } from 'node:path';

const approvalLimit = 4096;

export function isTrustedUnitCgroup(content, unit) {
  return content.split('\n').some((line) => {
    const fields = line.split(':');
    const [id, controller, path] = fields;
    return fields.length === 3 && /^\d+$/u.test(id) &&
      ((id === '0' && controller === '') || controller === 'name=systemd') && path === '/system.slice/' + unit;
  });
}

export async function isTrustedUnit(unit) {
  if (process.platform !== 'linux' || process.geteuid() === 0 || process.getegid() === 0) return false;
  try { return isTrustedUnitCgroup(await readFile('/proc/self/cgroup', 'utf8'), unit); }
  catch { return false; }
}

export function isTrustedApprovalFile(info, serviceGroup, limit = approvalLimit) {
  return Number.isInteger(serviceGroup) && serviceGroup > 0 && info.isFile() && info.uid === 0 &&
    info.gid === serviceGroup && (info.mode & 0o7777) === 0o440 && info.nlink === 1 && info.size > 0 && info.size <= limit;
}

export async function readTrustedRootApproval(path, limit = approvalLimit) {
  const group = process.getegid();
  const parent = dirname(path);
  if (await realpath(parent) !== parent) return null;
  for (let directory = parent; ; directory = dirname(directory)) {
    const info = await lstat(directory);
    if (!info.isDirectory() || info.uid !== 0 || (info.mode & 0o022) !== 0 ||
        (directory === parent && (info.gid !== group || (info.mode & 0o7777) !== 0o750))) return null;
    if (directory === dirname(directory)) break;
  }
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await handle.stat();
    if (!isTrustedApprovalFile(before, group, limit)) return null;
    const buffer = Buffer.alloc(limit + 1);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    const after = await lstat(path);
    const identity = ['dev', 'ino', 'size', 'mtimeMs', 'ctimeMs'];
    if (bytesRead !== before.size || !isTrustedApprovalFile(after, group, limit) ||
        identity.some((field) => before[field] !== after[field])) return null;
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, bytesRead)));
  } finally { await handle.close(); }
}

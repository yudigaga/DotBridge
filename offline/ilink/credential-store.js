import { constants } from 'node:fs';
import { lstat, mkdtemp, open, realpath, rename, rmdir, unlink } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';

import { isUuid } from '../../src/http.js';

const DIRECTORY = 'dotbridge-rc5-ilink';
const QR_DIRECTORY = 'dotbridge-rc5-ilink-qr';
const FILE = 'binding.json';
const MAX_BYTES = 16 * 1024;
const BINDING_KEYS = ['accountId', 'botId', 'senderId', 'conversationId'];
const RECORD_KEYS = ['binding', 'botToken', 'enrollmentSourceId'];
const QR_RECORD_KEYS = ['pairingId', 'scannerId', 'botId', 'botToken'];
const UID = process.geteuid ? BigInt(process.geteuid()) : null;
const STATS = { bigint: true };
const READ_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

const unavailable = () => new Error('ClawBot credential store unavailable');

function fields(value, keys) {
  if (typeof value !== 'object' || value === null || Reflect.ownKeys(value).length !== keys.length) throw unavailable();
  return keys.map((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw unavailable();
    return descriptor.value;
  });
}

const visibleAscii = (value, limit) => typeof value === 'string' &&
  value.length > 0 && value.length <= limit && !/[^\x21-\x7e]/u.test(value);

function readRecord(value) {
  const [binding, botToken, enrollmentSourceId] = fields(value, RECORD_KEYS);
  const identities = fields(binding, BINDING_KEYS);
  if (!identities.every((id) => visibleAscii(id, 256)) ||
      !visibleAscii(enrollmentSourceId, 256) || !visibleAscii(botToken, 4096)) throw unavailable();
  const [accountId, botId, senderId, conversationId] = identities;
  return { binding: { accountId, botId, senderId, conversationId }, botToken, enrollmentSourceId };
}

function readQrRecord(value) {
  const [pairingId, scannerId, botId, botToken] = fields(value, QR_RECORD_KEYS);
  if (!visibleAscii(pairingId, 36) || !isUuid(pairingId) || !visibleAscii(scannerId, 256) ||
      !visibleAscii(botId, 256) || scannerId === botId || !visibleAscii(botToken, 4096)) throw unavailable();
  return { pairingId, scannerId, botId, botToken };
}

async function entry(path) {
  try { return await lstat(path, STATS); }
  catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

const sameEntry = (before, after) => before && after && before.dev === after.dev && before.ino === after.ino;
const privateMode = (info, mode) => UID === null || (info.uid === UID && (info.mode & 0o7777n) === mode);

function validateFile(info) {
  if (!info?.isFile() || info.nlink !== 1n || !privateMode(info, 0o600n) ||
      info.size <= 0n || info.size > MAX_BYTES) throw unavailable();
}

async function readBinding(directory, parseRecord) {
  const folder = await entry(directory);
  if (!folder) return null;
  if (!folder.isDirectory() || !privateMode(folder, 0o700n) || await realpath(directory) !== directory) throw unavailable();
  const path = join(directory, FILE);
  const before = await entry(path);
  validateFile(before);
  const handle = await open(path, READ_FLAGS);
  try {
    const opened = await handle.stat(STATS);
    validateFile(opened);
    if (!sameEntry(before, opened) || !sameEntry(folder, await entry(directory))) throw unavailable();
    const bytes = Buffer.alloc(MAX_BYTES + 1);
    let length = 0;
    while (length < bytes.length) {
      const { bytesRead } = await handle.read(bytes, length, bytes.length - length, length);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    const after = await entry(path);
    validateFile(after);
    if (length > MAX_BYTES || !sameEntry(opened, after) || opened.size !== BigInt(length) ||
        opened.mtimeNs !== after.mtimeNs || !sameEntry(folder, await entry(directory))) throw unavailable();
    return parseRecord(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length))));
  } finally { await handle.close(); }
}

async function syncDirectory(path) {
  if (UID === null) return;
  const handle = await open(path, READ_FLAGS | (constants.O_DIRECTORY ?? 0));
  try { await handle.sync(); } finally { await handle.close(); }
}

async function removeUnpublished(directory, expected) {
  if (!sameEntry(expected, await entry(directory))) throw unavailable();
  try { await unlink(join(directory, FILE)); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  await rmdir(directory);
}

/**
 * stateParent is a trusted local directory. Its path and ancestors must stay
 * under the operator's control. Win32 access modes do not establish private ACLs.
 */
async function openStore(stateParent, directoryName, parseRecord) {
  try {
    if (typeof stateParent !== 'string' || !isAbsolute(stateParent) || resolve(stateParent) !== stateParent) throw unavailable();
    const directory = join(stateParent, directoryName);
    const parent = await entry(stateParent);
    async function validateParent() {
      const current = await entry(stateParent);
      if (!current?.isDirectory() || !sameEntry(parent, current) || await realpath(stateParent) !== stateParent ||
          (UID !== null && (current.uid !== UID || (current.mode & 0o22n) !== 0n))) throw unavailable();
    }
    async function load() {
      try {
        await validateParent();
        return await readBinding(directory, parseRecord);
      } catch { throw unavailable(); }
    }
    async function create(record) {
      try {
        const bytes = JSON.stringify(parseRecord(record));
        if (await load()) return false;
        const staging = await mkdtemp(join(stateParent, '.' + directoryName + '-pending-'));
        const pending = await entry(staging);
        let published = false;
        try {
          if (!pending?.isDirectory() || !privateMode(pending, 0o700n)) throw unavailable();
          const handle = await open(join(staging, FILE), 'wx', 0o600);
          try {
            await handle.writeFile(bytes, 'utf8');
            await handle.sync();
            validateFile(await handle.stat(STATS));
          } finally { await handle.close(); }
          await syncDirectory(staging);
          if (await load()) return false;
          // A directory with a fully written binding is nonempty. A competing
          // rename cannot replace it, and readers only see the completed file.
          try { await rename(staging, directory); }
          catch (error) {
            if (await load()) return false;
            throw error;
          }
          published = true;
          await syncDirectory(stateParent);
          return true;
        } finally {
          if (!published) await removeUnpublished(staging, pending);
        }
      } catch { throw unavailable(); }
    }
    await load();
    return { load, create };
  } catch { throw unavailable(); }
}

export async function openCredentialStore(stateParent) {
  return openStore(stateParent, DIRECTORY, readRecord);
}

export async function openQrCredentialStore(stateParent) {
  return openStore(stateParent, QR_DIRECTORY, readQrRecord);
}

import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, realpath, rename, unlink } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';

import { isUuid, matchesKeys } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';

const directoryName = 'dotbridge-rc5-ilink-peer-poll';
const cursorLimit = 16 * 1024;
const byteLimit = 2 * cursorLimit + 128;
const uid = process.geteuid ? BigInt(process.geteuid()) : null;
const stats = { bigint: true };
const readFlags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
const unavailable = () => new Error('ClawBot poll state unavailable');

async function entry(path) {
  try { return await lstat(path, stats); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

const sameEntry = (a, b) => a === b || Boolean(a && b && a.dev === b.dev && a.ino === b.ino);
const sameVersion = (a, b) => sameEntry(a, b) && a?.size === b?.size && a?.mtimeNs === b?.mtimeNs;
const privateMode = (info, mode) => uid === null || (info.uid === uid && (info.mode & 0o7777n) === mode);

function validFile(info, limit) {
  return info?.isFile() && info.nlink === 1n && privateMode(info, 0o600n) &&
    info.size > 0n && info.size <= BigInt(limit);
}

function validatedState(record) {
  if (!matchesKeys(record, ['cursor', 'cooldownUntil'])) throw unavailable();
  const { cursor, cooldownUntil } = record;
  if (typeof cursor !== 'string' || cursor.length > cursorLimit || /[^\x21-\x7e]/u.test(cursor) ||
      !Number.isSafeInteger(cooldownUntil) || cooldownUntil < 0) throw unavailable();
  return { cursor, cooldownUntil };
}

async function snapshot(path, { limit, parse, empty }) {
  const before = await entry(path);
  if (!before) return { info: null, value: empty() };
  if (!validFile(before, limit)) throw unavailable();
  const handle = await open(path, readFlags);
  try {
    const info = await handle.stat(stats);
    if (!validFile(info, limit) || !sameVersion(before, info)) throw unavailable();
    const bytes = Buffer.alloc(limit + 1);
    let length = 0;
    while (length < bytes.length) {
      const { bytesRead } = await handle.read(bytes, length, bytes.length - length, length);
      if (!bytesRead) break;
      length += bytesRead;
    }
    const after = await entry(path);
    if (!validFile(after, limit) || !sameVersion(info, after) || info.size !== BigInt(length)) throw unavailable();
    const raw = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length));
    return { info, value: parse(JSON.parse(raw)) };
  } finally { await handle.close(); }
}

async function syncDirectory(path) {
  if (uid === null) return;
  const handle = await open(path, readFlags | (constants.O_DIRECTORY ?? 0));
  try { await handle.sync(); } finally { await handle.close(); }
}

// A trial owns this cursor under one service process per binding. Use a single
// systemd unit or hold a host flock for the trial's lifetime. Win32 chmod modes
// do not establish private ACLs; the state parent must be operator-controlled.
export async function openPeerPollState(stateParent, qrBinding) {
  const { pairingId, scannerId, botId } = qrBinding ?? {};
  if (!isUuid(pairingId) || !ownerPeerBinding({ accountId: botId, botId, senderId: scannerId })) throw unavailable();
  const key = createHash('sha256').update(JSON.stringify([pairingId, scannerId, botId])).digest('hex');
  const store = await openPrivatePeerState(stateParent, directoryName, key + '.json', {
    limit: byteLimit, parse: validatedState, empty: () => ({ cursor: '', cooldownUntil: 0 }),
  });
  return {
    load: store.load,
    async save(value) { await store.save(value); },
  };
}

export async function openPrivatePeerState(stateParent, name, fileName, spec) {
  try {
    if (typeof stateParent !== 'string' || !isAbsolute(stateParent) || resolve(stateParent) !== stateParent ||
        !/^[a-z0-9][a-z0-9.-]*$/u.test(name) || !/^[a-z0-9][a-z0-9.-]*$/u.test(fileName)) throw unavailable();
    const directory = join(stateParent, name);
    const path = join(directory, fileName);
    const parent = await entry(stateParent);
    let directoryAnchor;

    async function verifyDirectory(create = false) {
      const current = await entry(stateParent);
      if (!current?.isDirectory() || !sameEntry(parent, current) || await realpath(stateParent) !== stateParent ||
          (uid !== null && (current.uid !== uid || (current.mode & 0o22n) !== 0n))) throw unavailable();
      let child = await entry(directory);
      let made = false;
      if (!child && create) {
        try { await mkdir(directory, { mode: 0o700 }); made = true; }
        catch (error) { if (error.code !== 'EEXIST') throw error; }
        child = await entry(directory);
        if (!child) throw unavailable();
      }
      if (directoryAnchor && !sameEntry(directoryAnchor, child)) throw unavailable();
      if (child) {
        if (!child.isDirectory() || !privateMode(child, 0o700n) || await realpath(directory) !== directory) throw unavailable();
        directoryAnchor = child;
      }
      if (made) await syncDirectory(stateParent);
      return child;
    }

    await verifyDirectory();
    return {
      async load() {
        try {
          if (!await verifyDirectory()) return spec.empty();
          const { value } = await snapshot(path, spec);
          await verifyDirectory();
          return value;
        } catch { throw unavailable(); }
      },
      async save(value) {
        try {
          const record = spec.parse(value);
          const bytes = JSON.stringify(record);
          await verifyDirectory(true);
          const prior = await snapshot(path, spec);
          if (spec.shouldReplace && !spec.shouldReplace(prior.value, record)) return false;
          const temporary = join(directory, '.pending-' + randomUUID());
          const handle = await open(temporary, 'wx', 0o600);
          let created;
          let published = false;
          try {
            try {
              created = await handle.stat(stats);
              await handle.writeFile(bytes, 'utf8');
              await handle.sync();
              if (!validFile(await handle.stat(stats), spec.limit)) throw unavailable();
            } finally { await handle.close(); }
            await verifyDirectory();
            const destination = await entry(path);
            const staged = await entry(temporary);
            if ((destination && !validFile(destination, spec.limit)) || !sameVersion(prior.info, destination) ||
                !validFile(staged, spec.limit) || !sameEntry(created, staged)) throw unavailable();
            await rename(temporary, path);
            published = true;
            await syncDirectory(directory);
            return true;
          } finally {
            if (!published && created && sameEntry(created, await entry(temporary))) await unlink(temporary);
          }
        } catch { throw unavailable(); }
      },
    };
  } catch { throw unavailable(); }
}

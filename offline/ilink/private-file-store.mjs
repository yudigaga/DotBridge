import { createHash, randomUUID } from 'node:crypto';
import { closeSync, lstatSync, openSync, readSync, realpathSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { eventArtifactBytes, inlineAttachmentBytes, selectedOriginalBytes } from './attachment-limits.mjs';

import { commonAttachmentType } from './attachment-types.mjs';
import { attachmentTextDecoders, decodeAttachmentText, isNativeMp4, matchesAttachmentContent, matchesAttachmentReader } from './attachment-content.mjs';
import { openOwnerOriginalSpool } from './owner-original-spool.mjs';

export const maxPrivateFileBytes = inlineAttachmentBytes;
const totalPayloadLimit = 32 * 1024 * 1024;
const receiptLimit = 32_768;
const lifetimeMs = 10 * 60_000;
const extensions = new Set(['.jpg', '.jpeg', '.png', '.pdf', '.zip', '.docx', '.xlsx', '.pptx', '.txt']);
const directImageNames = ['image.png', 'image.jpg'];
const idPattern = /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u;
const bindingPattern = /^[0-9a-f]{64}$/u;
const reservedName = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu;
const privateName = /(?:^|[. _-])(?:\.?(?:env|netrc)|id[_-](?:rsa|ecdsa|ed25519)|private[ _-]?keys?|api[ _-]?keys?|signing[ _-]?keys?|credentials?|secrets?|access[ _-]?tokens?|refresh[ _-]?tokens?|bot[ _-]?tokens?|tokens?|passwords?)(?:[. _-]|$)/iu;
const privateKeyBlock = /-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|KEY BLOCK)-----/iu;
const privateAssignment = /(?:^|[\s\x00{"'])["']?(?:access[_-]?token|refresh[_-]?token|bot[_-]?token|api[_-]?key|client[_-]?secret|password)["']?\s*[:=]\s*(?!["']?\x00)["']?\S/iu;
const signedLink = /https?:\/\/[^\s"'<>]{1,4096}[?&](?:x-amz-signature|x-goog-signature|signature|sig|token|access_token)=[^\s&"'<>]+/iu;
const signedQuery = /[?&](?:x-amz-signature|x-goog-signature|signature|sig|token|access_token)=/iu;
const blockedPathCharacters = /[/\\\p{C}\p{Zl}\p{Zp}:*?"<>|]/u;
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const unavailable = () => new Error('Private attachment store unavailable');

function validReference(bindingKey, direction, id) {
  return typeof bindingKey === 'string' && bindingKey.length === 64 && bindingPattern.test(bindingKey) &&
    (direction === 'inbound' || direction === 'outbound') &&
    typeof id === 'string' && idPattern.test(id);
}

function validArchiveHeader(bytes) {
  return (bytes.length >= 30 && bytes.readUInt32LE(0) === 0x04034b50) ||
    (bytes.length >= 22 && bytes.readUInt32LE(0) === 0x06054b50);
}

const extensionOf = (name) => name.slice(name.lastIndexOf('.')).toLowerCase();

export function isAttachmentName(name, { allowApk = false, allowMp4 = false } = {}) {
  if (typeof name !== 'string' || !name.isWellFormed() || Buffer.byteLength(name) > 180 ||
      name !== name.trim() || name.startsWith('.') || blockedPathCharacters.test(name)) return false;
  const comparable = name.normalize('NFKC');
  return !comparable.startsWith('.') && !blockedPathCharacters.test(comparable) &&
    !reservedName.test(comparable) && !privateName.test(comparable) &&
    (extensions.has(extensionOf(name)) || allowApk === true && extensionOf(name) === '.apk' ||
      allowMp4 === true && extensionOf(name) === '.mp4');
}

function validFile(name, bytes, allowApk, ownerFile = false) {
  const commonType = ownerFile ? commonAttachmentType(name) : null;
  if (ownerFile ? !commonType : !isAttachmentName(name, { allowApk })) return false;
  const containsPrivateMaterial = text => privateKeyBlock.test(text) || privateAssignment.test(text) ||
    (signedQuery.test(text) && signedLink.test(text));
  if (containsPrivateMaterial(bytes.toString('latin1'))) return false;
  if (commonType) {
    const decoded = decodeAttachmentText(commonType, bytes);
    return decoded === undefined ? matchesAttachmentContent(commonType, bytes) :
      decoded !== null && !containsPrivateMaterial(decoded);
  }
  switch (extensionOf(name)) {
    case '.jpg':
    case '.jpeg':
      return bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
    case '.png':
      return bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex'));
    case '.pdf':
      return /^%PDF-[12]\.\d/u.test(bytes.subarray(0, 8).toString('ascii'));
    case '.apk':
    case '.zip':
    case '.docx':
    case '.xlsx':
    case '.pptx':
      return validArchiveHeader(bytes);
    case '.txt':
      try {
        const text = textDecoder.decode(bytes);
        return Boolean(text.trim()) && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(text);
      } catch { return false; }
    default:
      return false;
  }
}

function privateMaterialScanner() {
  let compactTail = '';
  let truncated = false;
  let headerTail = '';
  let openHeader = false;
  return text => {
    // Whitespace can span arbitrary chunks in an assignment. Collapse it before retaining the bounded suffix.
    const compact = (compactTail + text).replace(/\s+/gu, ' ');
    const header = (openHeader ? '-----BEGIN ' : '') + headerTail + text;
    if (privateKeyBlock.test(header) || privateAssignment.test((truncated ? 'x' : '') + compact) || signedLink.test(compact)) return true;
    truncated ||= compact.length > 8192;
    compactTail = compact.slice(-8192);
    // Preserve the open state of a PEM header even when its label spans multiple reads.
    const split = Math.max(0, header.length - 32);
    openHeader = /-----BEGIN [A-Z0-9 ]*$(?![\s\S])/iu.test(header.slice(0, split));
    headerTail = header.slice(split);
    return false;
  };
}

function validateOwnerOriginalFile(fd, name, byteCount, expectedDigest, nativeVideo) {
  const type = commonAttachmentType(name);
  if (!type) return false;
  const read = (offset, length) => {
    const bytes = Buffer.alloc(length);
    let filled = 0;
    while (filled < length) {
      const count = readSync(fd, bytes, filled, length - filled, offset + filled);
      if (!count) throw unavailable();
      filled += count;
    }
    return bytes;
  };
  const text = attachmentTextDecoders(type, read(0, Math.min(byteCount, 2))).map(decoder =>
    ({ decoder, scan: privateMaterialScanner(), decoded: true, foundText: false, rejected: false }));
  if (!text.length && !matchesAttachmentReader(type, byteCount, read)) return false;
  if (nativeVideo && !isNativeMp4(byteCount, read)) return false;
  const scanRaw = privateMaterialScanner();
  const digest = createHash('sha256');
  function consume(state, bytes, stream) {
    if (!state.decoded) return;
    try {
      const value = state.decoder.decode(bytes, { stream });
      state.foundText ||= Boolean(value.trim());
      state.rejected ||= /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(value) || state.scan(value);
    } catch { state.decoded = false; }
  }
  for (let offset = 0; offset < byteCount; offset += 64 * 1024) {
    const bytes = read(offset, Math.min(byteCount - offset, 64 * 1024));
    try {
      digest.update(bytes);
      if (scanRaw(bytes.toString('latin1'))) return false;
      for (const state of text) consume(state, bytes, true);
    } finally { bytes.fill(0); }
  }
  for (const state of text) consume(state, undefined, false);
  const decoded = text.find(state => state.decoded);
  return digest.digest('hex') === expectedDigest && (!text.length || Boolean(decoded?.foundText && !decoded.rejected));
}

function privateMode(info, mode) {
  return typeof process.geteuid !== 'function' ||
    (info.uid === process.geteuid() && (info.mode & 0o7777) === mode);
}

function validateStateFile(path, optional = false) {
  let info;
  try { info = lstatSync(path); }
  catch (error) {
    if (optional && error.code === 'ENOENT') return;
    throw unavailable();
  }
  if (!info.isFile() || info.nlink !== 1 || !privateMode(info, 0o600)) throw unavailable();
}

function openDatabase(directory) {
  const folder = lstatSync(directory);
  const actual = realpathSync(directory);
  const samePath = process.platform === 'win32'
    ? actual.toLowerCase() === directory.toLowerCase() : actual === directory;
  if (!folder.isDirectory() || !samePath || !privateMode(folder, 0o700)) throw unavailable();
  const filename = join(directory, 'attachments.sqlite');
  try { closeSync(openSync(filename, 'wx', 0o600)); }
  catch (error) { if (error.code !== 'EEXIST') throw unavailable(); }
  validateStateFile(filename);
  for (const suffix of ['-journal', '-wal', '-shm']) validateStateFile(filename + suffix, true);
  return new DatabaseSync(filename);
}

/**
 * Accepts only a host-controlled directory. On Win32 its ACL must already be
 * private. File names are display metadata and never become filesystem paths.
 */
export function openPrivateFileStore(directory, { now = Date.now, eventArtifacts = false } = {}) {
  if (typeof directory !== 'string' || !isAbsolute(directory) || resolve(directory) !== directory ||
      typeof now !== 'function') throw unavailable();
  let db;
  const byteLimit = eventArtifacts === true ? eventArtifactBytes : maxPrivateFileBytes;
  try {
    db = openDatabase(directory);
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = DELETE;
      PRAGMA synchronous = FULL;
      PRAGMA secure_delete = ON;
      PRAGMA max_page_count = 12288;
      CREATE TABLE IF NOT EXISTS files (
        id_digest TEXT PRIMARY KEY NOT NULL,
        binding_key TEXT NOT NULL,
        name TEXT,
        sha256 TEXT,
        payload BLOB,
        byte_count INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS private_file_expiry ON files(expires_at) WHERE payload IS NOT NULL;
    `);
    const known = db.prepare('SELECT binding_key AS bindingKey FROM files WHERE id_digest = ?');
    const active = db.prepare(`
      SELECT name, sha256, byte_count AS byteCount,
        CASE WHEN length(payload) <= ${byteLimit} THEN payload END AS payload
      FROM files
      WHERE id_digest = ? AND binding_key = ? AND payload IS NOT NULL
        AND created_at <= ? AND expires_at > ?
    `);
    const activeMetadata = db.prepare(`
      SELECT name, sha256, byte_count AS byteCount, expires_at AS expiresAt
      FROM files
      WHERE id_digest = ? AND binding_key = ? AND length(payload) = byte_count
        AND byte_count > 0 AND byte_count <= ${byteLimit}
        AND created_at <= ? AND expires_at > ?
    `);
    const clear = db.prepare(`
      UPDATE files SET name = NULL, sha256 = NULL, payload = NULL, byte_count = 0
      WHERE id_digest = ? AND binding_key = ? AND payload IS NOT NULL
    `);
    const expire = db.prepare(`
      UPDATE files SET name = NULL, sha256 = NULL, payload = NULL, byte_count = 0
      WHERE payload IS NOT NULL AND expires_at <= ?
    `);
    const insert = db.prepare('INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    const usage = db.prepare('SELECT COUNT(*) AS count, COALESCE(SUM(byte_count),0) AS bytes FROM files');
    const directImage = db.prepare('SELECT 1 FROM files WHERE binding_key = ? AND name IN (?, ?) LIMIT 1');
    const windowHasImage = (bindingKey) => Boolean(directImage.get(bindingKey, ...directImageNames));
    const reference = (direction, id) => sha256(direction + '\0' + id);
    let expireOriginalMetadata;

    function transaction(work) {
      const at = now();
      if (!Number.isSafeInteger(at) || at <= 0 || !Number.isSafeInteger(at + lifetimeMs)) throw unavailable();
      db.exec('BEGIN IMMEDIATE');
      try {
        expire.run(at);
        expireOriginalMetadata?.run(at);
        const result = work(at);
        db.exec('COMMIT');
        return result;
      } catch (error) {
        if (db.isTransaction) db.exec('ROLLBACK');
        throw error;
      }
    }

    function read(digest, bindingKey, id, at, ownerFile = false) {
      const row = active.get(digest, bindingKey, at, at);
      if (!row) return null;
      if (row.payload === null) throw new Error('Private attachment integrity check failed');
      const bytes = Buffer.from(row.payload);
      if (bytes.length !== row.byteCount || bytes.length > byteLimit || sha256(bytes) !== row.sha256 ||
          !validFile(row.name, bytes, eventArtifacts === true, ownerFile)) throw new Error('Private attachment integrity check failed');
      return { id, name: row.name, sha256: row.sha256, byteCount: row.byteCount, bytes };
    }

    let inbox;
    let ownerOriginals;
    function openOriginalInbox() {
      if (inbox) return inbox;
      db.exec(`
        CREATE TABLE IF NOT EXISTS original_inbox (
          id_digest TEXT PRIMARY KEY REFERENCES files(id_digest),
          receipt_id TEXT NOT NULL UNIQUE,
          mime_type TEXT NOT NULL,
          state TEXT NOT NULL CHECK (state IN ('staged', 'reading', 'received')),
          received_at INTEGER,
          native_item_id TEXT
        ) STRICT
      `);
      const addReceipt = db.prepare("INSERT INTO original_inbox VALUES (?, ?, ?, 'staged', NULL, NULL)");
      expireOriginalMetadata = db.prepare(`
        UPDATE original_inbox SET mime_type = '', received_at = NULL, native_item_id = NULL
        WHERE mime_type <> '' AND id_digest IN (SELECT id_digest FROM files WHERE expires_at <= ?)
      `);
      const selectReceipt = db.prepare(`
        SELECT i.receipt_id AS receiptId, i.state, f.name, i.mime_type AS mimeType,
          f.byte_count AS byteCount, f.sha256, f.expires_at AS expiresAt,
          i.received_at AS receivedAt, i.native_item_id AS nativeItemId
        FROM original_inbox i JOIN files f ON i.id_digest = f.id_digest
        WHERE f.id_digest = ? AND f.binding_key = ? AND f.payload IS NOT NULL
          AND f.created_at <= ? AND f.expires_at > ?
      `);
      const begin = db.prepare("UPDATE original_inbox SET state = 'reading' WHERE id_digest = ? AND state = 'staged'");
      const complete = db.prepare(`
        UPDATE original_inbox SET state = 'received', received_at = ?, native_item_id = ?
        WHERE id_digest = ? AND state = 'reading'
      `);
      // Inbox bytes are only available through the one-time claim.
      const inboxKey = id => reference('original-inbox', id);
      const receipt = (key, bindingKey, at) => {
        const result = selectReceipt.get(key, bindingKey, at, at);
        return result ? { ...result } : null;
      };
      const scoped = (id, bindingKey, work) => validReference(bindingKey, 'inbound', id)
        ? transaction(at => work(inboxKey(id), at)) : null;

      inbox = Object.freeze({
        stage({ id, bindingKey, name, mimeType, byteCount, sha256: expectedDigest, bytes, expiresAt } = {}) {
          if (!validReference(bindingKey, 'inbound', id) || !(bytes instanceof Uint8Array) ||
              bytes.byteLength === 0 || bytes.byteLength > byteLimit || bytes.byteLength !== byteCount ||
              typeof mimeType !== 'string' || !/^[a-z]{1,16}\/[a-z0-9.+-]{1,100}$(?![\s\S])/u.test(mimeType) ||
              !Number.isSafeInteger(expiresAt)) return null;
          const payload = Buffer.from(bytes);
          if (!validFile(name, payload, false) || sha256(payload) !== expectedDigest) return null;
          return scoped(id, bindingKey, (key, at) => {
            if (expiresAt <= at) return null;
            const prior = receipt(key, bindingKey, at);
            if (prior) {
              return name === prior.name && mimeType === prior.mimeType &&
                byteCount === prior.byteCount && expectedDigest === prior.sha256 ? prior : null;
            }
            const limits = usage.get();
            if (known.get(key) || limits.count >= receiptLimit || limits.bytes + byteCount > totalPayloadLimit) return null;
            insert.run(key, bindingKey, name, expectedDigest, payload, byteCount, at, Math.min(expiresAt, at + lifetimeMs));
            addReceipt.run(key, randomUUID(), mimeType);
            return receipt(key, bindingKey, at);
          });
        },
        readReceipt({ id, bindingKey } = {}) {
          return scoped(id, bindingKey, (key, at) => receipt(key, bindingKey, at));
        },
        readClaimedReceipt({ id, bindingKey } = {}) {
          const at = now();
          if (!validReference(bindingKey, 'inbound', id) || !Number.isSafeInteger(at) || at <= 0) return null;
          const current = receipt(inboxKey(id), bindingKey, at);
          return current?.state === 'reading' ? current : null;
        },
        claim({ id, bindingKey } = {}) {
          return scoped(id, bindingKey, (key, at) => {
            const prior = receipt(key, bindingKey, at);
            if (prior?.state !== 'staged') return null;
            const original = read(key, bindingKey, id, at);
            if (!original || begin.run(key).changes !== 1) return null;
            return { receipt: { ...prior, state: 'reading' }, bytes: original.bytes };
          });
        },
        confirm({ id, bindingKey, receiptId, sha256: expectedDigest, byteCount, nativeItemId } = {}) {
          if (typeof nativeItemId !== 'string' || !idPattern.test(nativeItemId)) return null;
          return scoped(id, bindingKey, (key, at) => {
            const prior = receipt(key, bindingKey, at);
            if (!prior || prior.receiptId !== receiptId || prior.sha256 !== expectedDigest || prior.byteCount !== byteCount) return null;
            if (prior.state === 'received') return prior.nativeItemId === nativeItemId ? prior : null;
            if (prior.state !== 'reading' || complete.run(at, nativeItemId, key).changes !== 1) return null;
            return { ...prior, state: 'received', receivedAt: at, nativeItemId };
          });
        },
      });
      return inbox;
    }

    transaction(() => {});
    return {
      openOwnerOriginals() {
        ownerOriginals ??= openOwnerOriginalSpool({ db, directory, now,
          knownLegacy: key => Boolean(known.get(key)), validate: validateOwnerOriginalFile, validReference });
        return ownerOriginals;
      },
      openOriginalInbox,
      park({ bindingKey, direction, id, name, bytes, directImage = false, ownerFile = false } = {}) {
        if (!validReference(bindingKey, direction, id) || !(bytes instanceof Uint8Array) ||
            bytes.byteLength === 0 || bytes.byteLength > byteLimit) return null;
        if (directImage && (direction !== 'inbound' || !directImageNames.includes(name))) return null;
        const payload = Buffer.from(bytes);
        if (!validFile(name, payload, eventArtifacts === true && direction === 'outbound', ownerFile && direction === 'inbound')) return null;
        const digest = reference(direction, id);
        const hash = sha256(payload);
        return transaction((at) => {
          const limits = usage.get();
          // Retain only a hashed receipt after expiry. At the cap, reject new IDs instead of forgetting attempts.
          if (known.get(digest) || limits.count >= receiptLimit || limits.bytes + payload.length > totalPayloadLimit) return null;
          if (directImage && windowHasImage(bindingKey)) return null;
          insert.run(digest, bindingKey, name, hash, payload, payload.length, at, at + lifetimeMs);
          return { id, name, sha256: hash, byteCount: payload.length };
        });
      },
      hasDirectImage({ bindingKey } = {}) {
        return typeof bindingKey === 'string' && bindingKey.length === 64 && bindingPattern.test(bindingKey) && windowHasImage(bindingKey);
      },
      has({ bindingKey, direction, id } = {}) {
        if (!validReference(bindingKey, direction, id)) return false;
        return transaction(() => known.get(reference(direction, id))?.bindingKey === bindingKey);
      },
      claimSelected({ bindingKey, id, name, bytes } = {}) {
        if (!eventArtifacts || !validReference(bindingKey, 'outbound', id) ||
            !Buffer.isBuffer(bytes) || !bytes.length || bytes.length > selectedOriginalBytes ||
            !validFile(name, bytes, true, commonAttachmentType(name)?.extension === '.mp4')) return null;
        // The Peer already owns the complete verified original. Commit its one-use
        // receipt without writing another file-sized BLOB into the inbound quota.
        const key = reference('outbound', id);
        const hash = sha256(bytes);
        return transaction(at => {
          if (known.get(key) || usage.get().count >= receiptLimit) return null;
          insert.run(key, bindingKey, null, null, null, 0, at, at + lifetimeMs);
          return { id, name, sha256: hash, byteCount: bytes.length, bytes };
        });
      },
      peek({ bindingKey, direction, id, ownerFile = false } = {}) {
        if (!validReference(bindingKey, direction, id)) return null;
        return transaction((at) => read(reference(direction, id), bindingKey, id, at, ownerFile && direction === 'inbound'));
      },
      peekMetadata({ bindingKey, direction, id } = {}) {
        const at = now();
        if (!validReference(bindingKey, direction, id) || !Number.isSafeInteger(at) || at <= 0) return null;
        const row = activeMetadata.get(reference(direction, id), bindingKey, at, at);
        return row ? { ...row } : null;
      },
      consumeOutbound({ bindingKey, id } = {}) {
        if (!validReference(bindingKey, 'outbound', id)) return null;
        return transaction((at) => {
          const digest = reference('outbound', id);
          const result = read(digest, bindingKey, id, at);
          if (!result) return null;
          if (clear.run(digest, bindingKey).changes !== 1) throw unavailable();
          // The caller receives bytes only after the one-time claim has committed.
          return result;
        });
      },
      close() { db.close(); },
    };
  } catch {
    db?.close();
    throw unavailable();
  }
}

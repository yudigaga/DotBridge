import { createHash } from 'node:crypto';
import { isUuid, matchesKeys } from './src/http.js';
import { selectedOriginalBytes, selectedHandoffBudgetMs } from './offline/ilink/attachment-limits.mjs';
import { isAttachmentName } from './offline/ilink/private-file-store.mjs';

const selectionKeys = ['eventId', 'fileId', 'versionId', 'bindingKey', 'grantId', 'subscriptionId'];
const intentKeys = [...selectionKeys, 'sourceId', 'approvalId', 'name', 'sha256', 'byteCount', 'expiresAt'];
const same = (a, b, keys) => Boolean(a && b && keys.every(key => a[key] === b[key]));
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = x => typeof x === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(x);
const token = x => typeof x === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(x);
const select = x => Object.freeze(Object.fromEntries(selectionKeys.map(key => [key, x[key]])));
const absent = async () => null;

// Internal, single-recipient handoff; the transport is supplied by the existing authorized host.
export function createPickedFileHandoff({ enabled = false, readApprovedIntent, checkpoint, now = Date.now, signal } = {}) {
  if (enabled !== true || typeof readApprovedIntent !== 'function' || typeof now !== 'function' || signal?.aborted) {
    return Object.freeze({ stageOriginal: absent, readIntent: absent, readOriginal: absent, discard() { return false; }, close() {} });
  }
  let entry, expiryTimer, closed = false;
  function clear() {
    clearTimeout(expiryTimer);
    expiryTimer = undefined;
    entry?.bytes.fill(0);
    entry = undefined;
  }
  function close() {
    closed = true;
    clear();
    signal?.removeEventListener('abort', close);
  }
  signal?.addEventListener('abort', close, { once: true });
  function purge() {
    if (entry && now() >= entry.intent.expiresAt) clear();
  }
  async function authorized(input) {
    if (closed || !matchesKeys(input, selectionKeys) || !isUuid(input.eventId) ||
        !hex(input.bindingKey) || !token(input.grantId) || !token(input.fileId) ||
        typeof input.subscriptionId !== 'string' || !/^sub_[a-f0-9]{64}$(?![\s\S])/u.test(input.subscriptionId)) return null;
    const found = await readApprovedIntent(select(input));
    const at = now();
    return !closed && Number.isSafeInteger(at) && matchesKeys(found, intentKeys) &&
      same(input, found, selectionKeys) && token(found.sourceId) && token(found.approvalId) &&
      isAttachmentName(found.name, { allowApk: true, allowMp4: true }) && hex(found.sha256) &&
      found.versionId === 'sha256-' + found.sha256 && Number.isSafeInteger(found.byteCount) &&
      found.byteCount > 0 && found.byteCount <= selectedOriginalBytes && Number.isSafeInteger(found.expiresAt) &&
      found.expiresAt > at && found.expiresAt - at <= selectedHandoffBudgetMs(found.byteCount) ? Object.freeze({ ...found }) : null;
  }
  const guarded = fn => async (...args) => { try { return await fn(...args); } catch { return null; } };
  return Object.freeze({
    close,
    discard(lookup) {
      if (!matchesKeys(lookup, selectionKeys) || !same(lookup, entry?.intent, selectionKeys)) return false;
      clear();
      return true;
    },
    stageOriginal: guarded(async (lookup, raw) => {
      purge();
      const intent = await authorized(lookup);
      if (!intent || !Buffer.isBuffer(raw) || raw.length !== intent.byteCount) return null;
      let bytes = Buffer.from(raw);
      try {
        if (digest(bytes) !== intent.sha256 || !same(intent, await authorized(lookup), intentKeys)) return null;
        purge();
        if (closed || now() >= intent.expiresAt) return null;
        if (entry) return same(entry.intent, intent, intentKeys) ? select(intent) : null;
        entry = { bytes, intent };
        bytes = undefined;
        expiryTimer = setTimeout(clear, Math.max(1, intent.expiresAt - now()));
        expiryTimer.unref?.();
        return select(intent);
      } finally { bytes?.fill(0); }
    }),
    readIntent: guarded(async lookup => {
      purge();
      const current = await authorized(lookup);
      return current && (same(current, entry?.intent, intentKeys) || checkpoint?.has(current)) ? current : null;
    }),
    readOriginal: guarded(async (intent, { signal: operation } = {}) => {
      if (operation?.aborted || !matchesKeys(intent, intentKeys)) return null;
      purge();
      const current = await authorized(select(intent));
      if (operation?.aborted || !same(current, intent, intentKeys)) return null;
      const bytes = same(current, entry?.intent, intentKeys) ? Buffer.from(entry.bytes) : await checkpoint?.read(current, operation);
      if (!bytes) return null;
      if (operation?.aborted || !same(current, await authorized(select(intent)), intentKeys)) {
        bytes.fill(0);
        return null;
      }
      return { fileId: current.fileId, versionId: current.versionId, bytes };
    }),
  });
}


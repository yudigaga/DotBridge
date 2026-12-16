import { createHash } from 'node:crypto';
import { eventArtifactBytes } from '../offline/ilink/attachment-limits.mjs';
import { isAttachmentName } from '../offline/ilink/private-file-store.mjs';
import { isUuid, matchesKeys } from '../src/http.js';

const turnFields = ['projectId', 'threadId', 'runId'];
const selectionFields = ['eventId', 'taskId', ...turnFields, 'itemId'];
const referenceFields = ['resourceId', 'fileId', 'versionId', 'byteCount', 'sha256'];
const authorityFields = [...selectionFields, ...referenceFields, 'status', 'startedAt', 'completedAt', 'expiresAt'];
const sourceFields = [...selectionFields.slice(1), ...referenceFields];
const metadataFields = [...sourceFields, 'name', 'createdAt'];
const opaque = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const fileIdentifier = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$(?![\s\S])/u.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value);
const timestamp = value => Number.isSafeInteger(value) && value > 0;
const same = (left, right, fields) => Boolean(left && right && fields.every(field => left[field] === right[field]));
const subset = (record, fields) => Object.freeze(Object.fromEntries(fields.map(field => [field, record[field]])));
const unavailable = async () => null;

export function createXiaozhiOriginalPull({ enabled = false, readAuthorization, readCaller, source, now = Date.now } = {}) {
  if (enabled === false) return Object.freeze({ readMetadata: unavailable, readOriginal: unavailable });
  if (enabled !== true || ![readAuthorization, readCaller, source?.readMetadata, source?.readOriginal, now]
    .every(fn => typeof fn === 'function')) throw new TypeError('Authenticated original pull unavailable');
  const { readMetadata, readOriginal } = source;

  async function authorized(input, signal) {
    if (signal?.aborted) return null;
    const record = await readAuthorization(input, { signal });
    if (!matchesKeys(record, authorityFields) || !same(record, input, selectionFields) ||
        record.status !== 'completed' || !fileIdentifier(record.resourceId) || !fileIdentifier(record.fileId) ||
        !digest(record.sha256) || record.versionId !== 'sha256-' + record.sha256 ||
        !Number.isSafeInteger(record.byteCount) || record.byteCount < 1 || record.byteCount > eventArtifactBytes ||
        ![record.startedAt, record.completedAt, record.expiresAt].every(timestamp) || record.startedAt >= record.completedAt) return null;
    const authority = subset(record, authorityFields);
    const caller = await readCaller();
    const at = now();
    return !signal?.aborted && matchesKeys(caller, turnFields) && same(authority, caller, turnFields) &&
      timestamp(at) && authority.completedAt <= at && at < authority.expiresAt ? authority : null;
  }

  async function resolve(input, signal) {
    if (!matchesKeys(input, selectionFields) || !isUuid(input.eventId) || input.eventId.length !== 36 ||
        !selectionFields.slice(1).every(field => opaque(input[field]))) return null;
    const selection = subset(input, selectionFields);
    const authority = await authorized(selection, signal);
    if (!authority) return null;
    const scope = subset(authority, sourceFields);
    const found = await readMetadata(scope, { signal });
    if (!matchesKeys(found, metadataFields) || !same(found, scope, sourceFields) ||
        !isAttachmentName(found.name, { allowApk: true }) || !timestamp(found.createdAt) ||
        found.createdAt <= authority.startedAt || found.createdAt > authority.completedAt) return null;
    const metadata = Object.freeze({ eventId: selection.eventId, ...subset(found, metadataFields) });
    return same(authority, await authorized(selection, signal), authorityFields) ? { selection, authority, scope, metadata } : null;
  }

  return Object.freeze({
    async readMetadata(input, { signal } = {}) {
      try { return (await resolve(input, signal))?.metadata ?? null; }
      catch { return null; }
    },
    async readOriginal(input, { signal } = {}) {
      let bytes;
      try {
        const expected = await resolve(input, signal);
        if (!expected || signal?.aborted) return null;
        const found = await readOriginal(expected.scope, { signal });
        if (!matchesKeys(found, [...sourceFields, 'bytes']) || !same(found, expected.scope, sourceFields) ||
            !Buffer.isBuffer(found.bytes) || found.bytes.length !== expected.scope.byteCount) return null;
        bytes = Buffer.from(found.bytes);
        if (createHash('sha256').update(bytes).digest('hex') !== expected.scope.sha256 ||
            !same(expected.authority, await authorized(expected.selection, signal), authorityFields)) return null;
        const result = Object.freeze({ ...expected.metadata, bytes });
        bytes = undefined;
        return result;
      } catch { return null; }
      finally { bytes?.fill(0); }
    },
  });
}

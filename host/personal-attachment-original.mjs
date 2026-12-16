import { createHash } from 'node:crypto';
import { isUuid, matchesKeys } from '../src/http.js';
import { attachmentChunkBytes, eventArtifactBytes } from '../offline/ilink/attachment-limits.mjs';
import { isAttachmentName } from '../offline/ilink/private-file-store.mjs';

const toolName = 'read_personal_attachment';
const ids = ['eventId', 'attachmentId'];
const callerFields = ['projectId', 'threadId', 'runId', 'bindingKey', 'subscriptionId', 'grantId'];
const selectionFields = [...ids, ...callerFields, 'expiresAt'];
const fileFields = ['attachmentId', 'name', 'mimeType', 'byteCount', 'sha256'];
const chunkFields = [...fileFields, 'offset', 'nextOffset'];
const mime = {
  '.zip': 'application/zip',
  '.pdf': 'application/pdf',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
};
const opaque = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value);
const uuid = value => isUuid(value) && value.length === 36;
const same = (left, right, fields) => fields.every(key => left[key] === right[key]);
export const isAttachmentLookup = input => matchesKeys(input, ids) && ids.every(key => uuid(input[key]));
export const sameAttachmentSelection = (left, right) => Boolean(left && right && same(left, right, selectionFields));

export function createAttachmentSelectionReader({ readSelection, readCaller, now = Date.now }) {
  if (![readSelection, readCaller, now].every(fn => typeof fn === 'function')) {
    throw new TypeError('Trusted attachment selection unavailable');
  }
  return async function current(input) {
    if (!isAttachmentLookup(input)) return null;
    const found = await readSelection(input);
    if (!matchesKeys(found, selectionFields)) return null;
    const selected = Object.freeze({ ...found });
    const caller = await readCaller();
    const at = now();
    if (!matchesKeys(caller, callerFields) ||
        !same(selected, input, ids) || !same(selected, caller, callerFields) ||
        !callerFields.every(key => key === 'bindingKey' ? digest(caller[key]) : opaque(caller[key])) ||
        !Number.isSafeInteger(at) || !Number.isSafeInteger(selected.expiresAt) ||
        at <= 0 || at >= selected.expiresAt) return null;
    return selected;
  };
}

function readChunk(result, scope, offset, pinned) {
  if (result?.isError || !matchesKeys(result?.structuredContent, chunkFields) ||
      !Array.isArray(result.content) || result.content.length !== 1) return null;
  const info = result.structuredContent;
  if (info.attachmentId !== scope.attachmentId || info.offset !== offset ||
      !Number.isSafeInteger(info.byteCount) || info.byteCount <= offset || info.byteCount > eventArtifactBytes ||
      !isAttachmentName(info.name) || !digest(info.sha256) ||
      mime[info.name.slice(info.name.lastIndexOf('.')).toLowerCase()] !== info.mimeType ||
      (pinned && !same(info, pinned, fileFields))) return null;

  const length = Math.min(attachmentChunkBytes, info.byteCount - offset);
  const next = offset + length;
  const [entry] = result.content;
  if (info.nextOffset !== (next === info.byteCount ? null : next) ||
      !matchesKeys(entry, ['type', 'resource']) || entry.type !== 'resource' ||
      !matchesKeys(entry.resource, ['uri', 'mimeType', 'blob'])) return null;
  const { uri, mimeType, blob } = entry.resource;
  if (uri !== 'urn:dotbridge:private-attachment:' + scope.attachmentId + '#' + offset ||
      mimeType !== 'application/octet-stream' || typeof blob !== 'string' ||
      blob.length !== 4 * Math.ceil(length / 3)) return null;
  const bytes = Buffer.from(blob, 'base64');
  return bytes.length === length && bytes.toString('base64') === blob ? { info, bytes } : null;
}

// The existing grant and event-to-run binding come from the authorized host.
// Its private delivery callback persists a receipt for eventId + attachmentId.
export function createPersonalAttachmentOriginalReader({
  readSelection, readCaller, callTool, deliverOriginal, now = Date.now,
} = {}) {
  if (![callTool, deliverOriginal].every(fn => typeof fn === 'function')) {
    throw new TypeError('Trusted attachment handoff unavailable');
  }
  const current = createAttachmentSelectionReader({ readSelection, readCaller, now });
  const active = new Set();

  return async function deliver(input, { signal } = {}) {
    if (!isAttachmentLookup(input) || signal?.aborted) return null;
    const lookup = Object.freeze({ eventId: input.eventId, attachmentId: input.attachmentId });
    const key = lookup.eventId + ':' + lookup.attachmentId;
    if (active.has(key)) return null;
    active.add(key);
    let original;
    try {
      const scope = await current(lookup);
      if (!scope || signal?.aborted) return null;
      const stillAuthorized = async () => {
        if (signal?.aborted) return false;
        const observed = await current(lookup);
        return sameAttachmentSelection(observed, scope) && !signal?.aborted;
      };
      let pinned;
      let offset = 0;
      while (offset !== null) {
        const result = await callTool(toolName, { ...lookup, offset, expectedSha256: pinned?.sha256 ?? null }, scope, { signal });
        if (!await stillAuthorized()) return null;
        const chunk = readChunk(result, scope, offset, pinned);
        if (!chunk) return null;
        if (!pinned) {
          const { name, mimeType, byteCount, sha256 } = chunk.info;
          pinned = Object.freeze({ attachmentId: lookup.attachmentId, name, mimeType, byteCount, sha256 });
          original = Buffer.alloc(byteCount);
        }
        chunk.bytes.copy(original, offset);
        chunk.bytes.fill(0);
        offset = chunk.info.nextOffset;
      }

      if (createHash('sha256').update(original).digest('hex') !== pinned.sha256 || !await stillAuthorized()) return null;
      const delivered = await deliverOriginal(scope, { ...pinned, bytes: original }, { stillAuthorized });
      return delivered === true ? pinned : null;
    } catch {
      return null;
    } finally {
      original?.fill(0);
      active.delete(key);
    }
  };
}

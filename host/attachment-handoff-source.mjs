import { commonAttachmentType } from '../offline/ilink/attachment-types.mjs';
import { eventArtifactBytes } from '../offline/ilink/attachment-limits.mjs';
import { sha256 } from './attachment-handoff-digest.mjs';
import { segmentedChunkBytes } from './attachment-handoff-format.mjs';

const fields = ['attachmentId', 'name', 'mimeType', 'byteCount', 'sha256'];
const exact = (object, keys) => object && typeof object === 'object' && !Array.isArray(object) &&
  Object.keys(object).length === keys.length && keys.every(key => Object.hasOwn(object, key));

export const isAttachmentEventId = value => typeof value === 'string' && value.length === 36 &&
  /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.test(value);

export function cloudHandoffPayload(result) {
  const wrapper = result?.structuredContent;
  const value = wrapper?.structuredContent ?? wrapper;
  if (result?.error || result?.isError || wrapper?.isError || value?.isError) return null;
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

export function canUseAttachmentBase64() {
  return (typeof Uint8Array.fromBase64 === 'function' && typeof Uint8Array.prototype.toBase64 === 'function') ||
    (typeof atob === 'function' && typeof btoa === 'function');
}

export function decodeAttachmentBase64(text, url = false) {
  if (typeof Uint8Array.fromBase64 === 'function') {
    return Uint8Array.fromBase64(text, url ? { alphabet: 'base64url' } : undefined);
  }
  const value = url ? text.replaceAll('-', '+').replaceAll('_', '/') : text;
  return Uint8Array.from(atob(value), character => character.charCodeAt(0));
}

export function encodeAttachmentBase64(bytes, url = false) {
  if (typeof Uint8Array.prototype.toBase64 === 'function') {
    return bytes.toBase64(url ? { alphabet: 'base64url', omitPadding: true } : undefined);
  }
  let value = '';
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    value += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  }
  const encoded = btoa(value);
  return url ? encoded.replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '') : encoded;
}

export function inspectAttachmentPart(result, { attachmentId, offset }, pinned, {
  chunkBytes = segmentedChunkBytes, maxBytes = eventArtifactBytes,
} = {}) {
  if (!Array.isArray(result?.content) || result.content.length !== 1) return null;
  const info = cloudHandoffPayload(result);
  if (!exact(info, [...fields, 'offset', 'nextOffset']) || info.offset !== offset ||
      info.attachmentId !== attachmentId || !Number.isSafeInteger(info.byteCount) ||
      info.byteCount <= offset || info.byteCount > maxBytes || typeof info.mimeType !== 'string' ||
      commonAttachmentType(info.name)?.mimeType !== info.mimeType ||
      typeof info.sha256 !== 'string' || !/^[a-f0-9]{64}$(?![\s\S])/u.test(info.sha256) ||
      (pinned && !fields.every(key => info[key] === pinned[key]))) return null;

  const end = Math.min(offset + chunkBytes, info.byteCount);
  const { type, resource } = result.content[0] ?? {};
  if (info.nextOffset !== (end === info.byteCount ? null : end) || type !== 'resource' ||
      !exact(resource, ['uri', 'mimeType', 'blob']) || resource.mimeType !== 'application/octet-stream' ||
      resource.uri !== 'urn:dotbridge:private-attachment:' + attachmentId + '#' + offset ||
      typeof resource.blob !== 'string' || resource.blob.length !== 4 * Math.ceil((end - offset) / 3)) return null;
  return { info, end, blob: resource.blob };
}

export async function receiveAttachmentOriginal(readOriginal, data, { consume, signal, parallelReads = false } = {}) {
  const rejected = () => ({ outcome: 'rejected' });
  let original;
  try {
    if (signal?.aborted || !exact(data, ['eventId', 'attachmentId']) ||
        !isAttachmentEventId(data.eventId) || !isAttachmentEventId(data.attachmentId) ||
        typeof readOriginal !== 'function' || !canUseAttachmentBase64() || typeof parallelReads !== 'boolean' ||
        (consume !== undefined && typeof consume !== 'function')) return rejected();
    const { eventId, attachmentId } = data;
    let pinned;
    async function readPart(offset) {
      if (signal?.aborted) return false;
      const args = { eventId, attachmentId, offset, expectedSha256: pinned?.sha256 ?? null };
      const result = await readOriginal(args);
      if (signal?.aborted) return false;
      const inspected = inspectAttachmentPart(result, args, pinned);
      if (!inspected) return false;
      const { info, end, blob } = inspected;
      if (!pinned) {
        pinned = Object.freeze(Object.fromEntries(fields.map(key => [key, info[key]])));
        original = new Uint8Array(Math.ceil((info.byteCount + 9) / 64) * 64);
      }
      const part = decodeAttachmentBase64(blob);
      try {
        if (part.length !== end - offset || encodeAttachmentBase64(part) !== blob) return false;
        original.set(part, offset);
      } finally { part.fill(0); }
      return true;
    }

    if (!await readPart(0)) return rejected();
    if (parallelReads) {
      for (let offset = segmentedChunkBytes; offset < pinned.byteCount;) {
        const reads = [];
        for (let slot = 0; slot < 4 && offset < pinned.byteCount; slot++, offset += segmentedChunkBytes) {
          reads.push(readPart(offset));
        }
        // Drain the outstanding writes before wiping the shared buffer.
        const results = await Promise.allSettled(reads);
        if (results.some(result => result.status !== 'fulfilled' || result.value !== true)) return rejected();
      }
    } else {
      for (let offset = segmentedChunkBytes; offset < pinned.byteCount; offset += segmentedChunkBytes) {
        if (!await readPart(offset)) return rejected();
      }
    }
    const { name, mimeType, byteCount, sha256: expected } = pinned;
    if (signal?.aborted || sha256(original, byteCount) !== expected) return rejected();
    if (consume) {
      const metadata = Object.freeze({ name, mimeType, byteCount, sha256: expected });
      const copy = original.slice(0, byteCount);
      original.fill(0);
      try {
        if (await consume(copy, metadata) !== true || signal?.aborted) return rejected();
      } finally { copy.fill(0); }
    }
    return { outcome: 'verified_in_memory', byteCount, sha256: expected };
  } catch { return rejected(); }
  finally { original?.fill(0); }
}

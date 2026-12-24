import { cloudHandoffPayload, decodeAttachmentBase64, encodeAttachmentBase64,
  receiveAttachmentOriginal } from './attachment-handoff-source.mjs';
import { eventArtifactBytes } from '../offline/ilink/attachment-limits.mjs';
import { batchedChunkBytes, segmentedChunkBytes } from './attachment-handoff-format.mjs';

const ticketFormat = /^[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{86}$(?![\s\S])/u;
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value);
const localPath = value => typeof value === 'string' && value.length <= 4096 &&
  /^(?:\/(?!\/)|[A-Za-z]:[\\/])/u.test(value) && !/\p{C}/u.test(value);
const fileFields = ['name', 'byteCount', 'sha256'];
const scopeFields = ['hostId', 'projectId', 'threadId', 'pageId'];
const inboxFields = ['hostId', 'inboxId'];
const renewalLeadMs = 8_000;
const maxRenewals = 12;
const maxStalledRecoveries = 2;
async function transferPayload(call, args) {
  try { return cloudHandoffPayload(await call(args)); }
  catch { return null; }
}

export function savedOriginal(response, file) {
  if (response?.outcome !== 'saved' || !localPath(response.path) ||
      !fileFields.every(key => response[key] === file[key])) return null;
  return Object.freeze({ path: response.path, name: file.name, byteCount: file.byteCount, sha256: file.sha256 });
}

function ticketOpen(issued, at, signal, minimumRemaining = 0) {
  return !signal?.aborted && Number.isSafeInteger(at) && at > 0 && at + minimumRemaining < issued.expiresAt;
}

function readyOffset(response, file, chunkBytes) {
  const offset = response?.nextOffset;
  return response?.outcome === 'ready' && Number.isSafeInteger(offset) && offset >= 0 &&
    offset < file.byteCount && offset % chunkBytes === 0 ? offset : null;
}

export function ticketFor(approval, selection, file, scope, now, version) {
  const { ticket } = approval ?? {};
  if (approval?.outcome !== 'authorized' || typeof ticket !== 'string' || !ticketFormat.test(ticket) ||
      !Number.isSafeInteger(now) || now <= 0) return null;
  const [encoded] = ticket.split('.');
  const decoded = decodeAttachmentBase64(encoded, true);
  if (encodeAttachmentBase64(decoded, true) !== encoded) return null;
  // The issuer's claims screen the transfer locally. WEI verifies the signature.
  const claims = JSON.parse(decodeURIComponent(Array.from(decoded, byte =>
    '%' + byte.toString(16).padStart(2, '0')).join('')));
  if (!claims || claims.eventId !== selection.eventId || claims.attachmentId !== selection.attachmentId ||
      !(version ? inboxFields : scopeFields).every(key => claims[key] === scope[key]) ||
      (version && (claims.commandEventId !== version.commandEventId || claims.jobId !== version.jobId ||
        claims.expiresAt > version.expiresAt)) ||
      !fileFields.every(key => claims[key] === file[key]) || !Number.isSafeInteger(claims.issuedAt) ||
      !Number.isSafeInteger(claims.expiresAt) || claims.issuedAt <= 0 ||
      claims.issuedAt > now + 2000 || claims.expiresAt <= now || claims.expiresAt <= claims.issuedAt ||
      claims.expiresAt - claims.issuedAt > 90_000) return null;
  return { ticket, issuedAt: claims.issuedAt, expiresAt: claims.expiresAt };
}

export function createWechatSegmentedOriginal({
  enabled = false, readOriginal, issueTicket, deliver, readSavedReceipt, readProgress, target, onStage, inspectSavedOriginal,
  expectedSha256, expectedByteCount, chunkBytes = segmentedChunkBytes, recoverOnly = false, parallelReads = false, now = Date.now,
} = {}) {
  if (enabled !== true) return async () => null;
  if (![readOriginal, issueTicket, now].every(value => typeof value === 'function') ||
      typeof recoverOnly !== 'boolean' || typeof parallelReads !== 'boolean' ||
      (!recoverOnly && typeof deliver !== 'function') ||
      (readSavedReceipt !== undefined && typeof readSavedReceipt !== 'function') ||
      (readProgress !== undefined && typeof readProgress !== 'function') ||
      (recoverOnly && !readSavedReceipt && !readProgress) ||
      (chunkBytes !== segmentedChunkBytes && chunkBytes !== batchedChunkBytes) ||
      !target || !scopeFields.every(key => typeof target[key] === 'string' && target[key].length > 0) ||
      (onStage !== undefined && typeof onStage !== 'function') ||
      (inspectSavedOriginal !== undefined && typeof inspectSavedOriginal !== 'function') ||
      (expectedSha256 !== undefined && !digest(expectedSha256)) ||
      (expectedByteCount !== undefined && (!Number.isSafeInteger(expectedByteCount) ||
        expectedByteCount < 1 || expectedByteCount > eventArtifactBytes))) {
    throw new TypeError('Segmented attachment handoff unavailable');
  }
  const route = Object.freeze(Object.fromEntries(scopeFields.map(key => [key, target[key]])));
  async function source(args) {
    const expected = expectedSha256 === undefined ? args : { ...args, expectedSha256 };
    const result = await readOriginal(expected);
    const info = cloudHandoffPayload(result);
    if ((expectedSha256 !== undefined && info?.sha256 !== expectedSha256) ||
        (expectedByteCount !== undefined && info?.byteCount !== expectedByteCount)) return null;
    return { ...result, structuredContent: info };
  }
  function report(phase) {
    // Diagnostics stay optional after a successful remote commit.
    try { void Promise.resolve(onStage?.(phase)).catch(() => {}); } catch { /* optional telemetry */ }
  }

  async function lookup(issued, signal, read) {
    if (!read || !ticketOpen(issued, now(), signal)) return null;
    report('receipt_checking');
    const response = await transferPayload(read, { ticket: issued.ticket });
    return ticketOpen(issued, now(), signal) ? response : null;
  }

  async function lookupProgress(issued, signal) {
    const status = await lookup(issued, signal, readProgress);
    if (status == null || status.outcome === 'unavailable') return lookup(issued, signal, readProgress);
    return status;
  }

  async function requestTicket(selection, file, signal, previous) {
    if (signal?.aborted) return null;
    const approval = await transferPayload(issueTicket, { eventId: selection.eventId });
    if (signal?.aborted) return null;
    const issued = ticketFor(approval, selection, file, route, now());
    if (!issued || (previous && (issued.ticket === previous.ticket || issued.issuedAt < previous.issuedAt))) return null;
    return issued;
  }

  async function sendBatch(issued, bytes, offset, nextOffset) {
    // Encode an offset-zero copy to support V8 runtimes that ignore a view's offset.
    const chunk = new Uint8Array(bytes.subarray(offset, nextOffset));
    let data;
    try { data = encodeAttachmentBase64(chunk); }
    finally { chunk.fill(0); }
    return transferPayload(deliver, { ticket: issued.ticket, offset, data });
  }

  async function resumeOriginal(bytes, file, selection, initial, signal) {
    let issued = initial;
    let renewals = 0;
    async function renew() {
      if (renewals >= maxRenewals) return false;
      renewals++;
      const replacement = await requestTicket(selection, file, signal, issued);
      if (!replacement) return false;
      issued = replacement;
      report('ticket_renewed');
      return true;
    }

    let status = await lookupProgress(issued, signal);
    if (status?.outcome === 'saved') return savedOriginal(status, file);
    let offset = readyOffset(status, file, chunkBytes);
    if (offset === null) return null;

    let submittedEnd = offset;
    let stalled = 0;
    while (!signal?.aborted) {
      const uncertain = submittedEnd !== offset;
      if (uncertain || !ticketOpen(issued, now(), signal, renewalLeadMs)) {
        if (!await renew()) return null;
        status = await lookupProgress(issued, signal);
        if (status?.outcome === 'saved') return savedOriginal(status, file);
        const confirmed = readyOffset(status, file, chunkBytes);
        if (confirmed !== offset && confirmed !== submittedEnd) return null;
        if (confirmed > offset) stalled = 0;
        else if (uncertain && ++stalled > maxStalledRecoveries) return null;
        offset = submittedEnd = confirmed;
        if (!ticketOpen(issued, now(), signal, renewalLeadMs)) return null;
      }

      submittedEnd = Math.min(bytes.length, offset + chunkBytes);
      const response = await sendBatch(issued, bytes, offset, submittedEnd);
      if (signal?.aborted) return null;
      if (submittedEnd === bytes.length) {
        const saved = savedOriginal(response, file);
        if (saved) return saved;
      } else if (response?.outcome === 'accepted' && response.nextOffset === submittedEnd) {
        offset = submittedEnd;
        stalled = 0;
      }
    }
    return null;
  }

  return async (data, { signal } = {}) => {
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      report('source_rejected');
      return null;
    }
    const selection = Object.freeze({ ...data });
    let failedAt = 'source_rejected';
    let receipt;
    const result = await receiveAttachmentOriginal(source, selection, {
      signal, parallelReads,
      async consume(bytes, file) {
        report('source_verified');
        failedAt = 'ticket_rejected';
        const issued = await requestTicket(selection, file, signal);
        if (!issued) return false;
        report('ticket_issued');

        if (recoverOnly) {
          failedAt = 'receipt_unavailable';
          const status = readProgress ? await lookupProgress(issued, signal) : await lookup(issued, signal, readSavedReceipt);
          receipt = savedOriginal(status, file);
        } else if (readProgress) {
          failedAt = 'transfer_rejected';
          report('segmenting');
          receipt = await resumeOriginal(bytes, file, selection, issued, signal);
        } else {
          failedAt = 'transfer_rejected';
          report('segmenting');
          for (let offset = 0; offset < bytes.length; offset += chunkBytes) {
            if (!ticketOpen(issued, now(), signal)) return false;
            const nextOffset = Math.min(bytes.length, offset + chunkBytes);
            const response = await sendBatch(issued, bytes, offset, nextOffset);
            if (signal?.aborted) return false;
            if (nextOffset < bytes.length) {
              if (response?.outcome !== 'accepted' || response.nextOffset !== nextOffset) return false;
            } else {
              receipt = savedOriginal(response, file) ?? savedOriginal(await lookup(issued, signal, readSavedReceipt), file);
            }
          }
        }
        if (!receipt) return false;
        if (inspectSavedOriginal) inspectSavedOriginal(bytes, file);
        return true;
      },
    });
    if (result.outcome !== 'verified_in_memory' || !receipt) {
      report(signal?.aborted ? 'interrupted' : failedAt);
      return null;
    }
    report('saved');
    return receipt;
  };
}

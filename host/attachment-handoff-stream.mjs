import { inboundOriginalBytes } from '../offline/ilink/attachment-limits.mjs';
import { batchedChunkBytes } from './attachment-handoff-format.mjs';
import { cloudHandoffPayload, decodeAttachmentBase64, encodeAttachmentBase64, inspectAttachmentPart }
  from './attachment-handoff-source.mjs';
import { savedOriginal, ticketFor } from './attachment-handoff-transfer.mjs';

const leadMs = 20_000;
const maxStalledRecoveries = 5;
const recoveryDelays = [0, 1_000, 2_000, 4_000];

async function callHandoffTool(tool, input) {
  try { return await tool(input); }
  catch { return null; }
}

export async function readAttachmentBatch(read, selection, commandEventId, offset, metadata) {
  const { eventId, attachmentId, jobId } = selection;
  const args = { eventId, attachmentId, commandEventId, jobId, offset, expectedSha256: metadata?.sha256 ?? null,
    rangeBytes: batchedChunkBytes };
  const response = await callHandoffTool(read, args);
  const part = inspectAttachmentPart(response, args, metadata, { chunkBytes: batchedChunkBytes, maxBytes: inboundOriginalBytes });
  if (!part) return null;
  let bytes;
  try {
    bytes = decodeAttachmentBase64(part.blob);
    if (bytes.length !== part.end - offset || encodeAttachmentBase64(bytes) !== part.blob) return null;
    return { metadata: Object.freeze({ attachmentId, name: part.info.name, mimeType: part.info.mimeType,
      byteCount: part.info.byteCount, sha256: part.info.sha256 }), end: part.end, data: part.blob };
  } catch { return null; }
  finally { bytes?.fill(0); }
}

export async function streamAttachmentOriginal({ selection, inbox, version, metadata, readOriginal, authorize,
  readProgress, collectBatch, grouped, recoverOnly, now, wait, deadline }) {
  const blocked = stage => ({ status: 'blocked', stages: [stage] });
  const verified = receipt => ({ status: 'saved', receipt });
  function active() {
    const current = now();
    return Number.isSafeInteger(current) && current > 0 && current < deadline;
  }
  const authorization = Object.freeze({ eventId: version.commandEventId, jobId: selection.jobId,
    ...(grouped && { originalEventId: selection.eventId }) });
  const binding = { ...version, jobId: selection.jobId };
  let issued;
  async function recover(tool, args, expiresAt = deadline) {
    for (const delay of recoveryDelays) {
      if (!active() || now() + delay >= expiresAt) return null;
      if (delay) await wait(delay);
      if (!active() || now() >= expiresAt) return null;
      const response = cloudHandoffPayload(await callHandoffTool(tool, args));
      if (!active() || now() >= expiresAt) return null;
      if (response) return response;
    }
    return null;
  }
  async function renew() {
    const approval = await recover(authorize, authorization);
    if (!active()) return false;
    let next;
    try { next = ticketFor(approval, selection, metadata, inbox, now(), binding); }
    catch { return false; }
    if (!next || (issued && (next.issuedAt < issued.issuedAt || next.ticket === issued.ticket))) return false;
    issued = next;
    return true;
  }
  const ticketOpen = (lead = 0) => active() && now() + lead < issued.expiresAt;

  async function progress() {
    let response = await recover(readProgress, { ticket: issued.ticket }, issued.expiresAt);
    if (!response && active() && !ticketOpen(leadMs) && await renew()) {
      response = await recover(readProgress, { ticket: issued.ticket }, issued.expiresAt);
    }
    return response;
  }

  function readyOffset(value) {
    const offset = value?.nextOffset;
    return value?.outcome === 'ready' && Number.isSafeInteger(offset) && offset >= 0 && offset < metadata.byteCount &&
      offset % batchedChunkBytes === 0 ? offset : null;
  }

  if (!await renew()) return blocked(active() ? 'ticket_verification_failed' : 'window_expired');
  let checked = await progress();
  let receipt = savedOriginal(checked, metadata);
  if (receipt) return verified(receipt);
  let offset = readyOffset(checked);
  if (offset === null || recoverOnly) return blocked(active() ? 'receiver_response_unavailable' : 'window_expired');

  let submittedEnd = offset;
  let stalled = 0;
  let part;
  let nextPart;
  while (active()) {
    const uncertain = submittedEnd !== offset;
    if (uncertain || !ticketOpen(leadMs)) {
      if (!await renew()) break;
      checked = await progress();
      receipt = savedOriginal(checked, metadata);
      if (receipt) return verified(receipt);
      const confirmed = readyOffset(checked);
      if (confirmed !== offset && confirmed !== submittedEnd) return blocked('receiver_response_unavailable');
      if (confirmed > offset) {
        stalled = 0;
        part = undefined;
      } else if (uncertain && ++stalled > maxStalledRecoveries) return blocked('receiver_response_unavailable');
      offset = submittedEnd = confirmed;
      if (!ticketOpen(leadMs)) break;
    }

    if (!part) {
      part = await (nextPart ?? readAttachmentBatch(readOriginal, selection, version.commandEventId, offset, metadata));
      nextPart = undefined;
    }
    if (!active()) break;
    if (!part) return blocked('source_verification_failed');
    if (!ticketOpen(leadMs)) continue;
    submittedEnd = part.end;
    // Overlap one verified source read with the write. Only WEI can advance the offset.
    if (!nextPart && submittedEnd < metadata.byteCount) {
      nextPart = readAttachmentBatch(readOriginal, selection, version.commandEventId, submittedEnd, metadata);
    }
    const response = cloudHandoffPayload(await callHandoffTool(collectBatch,
      { ticket: issued.ticket, offset, data: part.data }));
    if (!active()) break;
    if (submittedEnd === metadata.byteCount) {
      receipt = savedOriginal(response, metadata);
      if (receipt) return verified(receipt);
    } else if (response?.outcome === 'accepted' && response.nextOffset === submittedEnd) {
      offset = submittedEnd;
      part = undefined;
      stalled = 0;
    }
  }
  return blocked(active() ? 'ticket_response_unavailable' : 'window_expired');
}

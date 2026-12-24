import { createHash, KeyObject } from 'node:crypto';
import { createHostLocalAttachmentWriter } from './local-attachment.mjs';
import { segmentedChunkBytes, validateSegmentInput } from '../attachment-handoff-format.mjs';
import { verifyInboundHandoffTicket } from '../../runtime/inbound-handoff-ticket.mjs';
import { createSignedOriginalRequests } from './wei-signed-original-requests.mjs';

const routeFields = ['hostId', 'projectId', 'threadId'];
const maxRecentAttempts = 256;
const attachmentKey = ({ eventId, attachmentId }) => `${eventId}:${attachmentId}`;

export function createWindowsSegmentedTicketAction({
  enabled = false, publicKey, pageId, target, directory, verifyPrivateDirectory, onStage, now = Date.now,
} = {}) {
  if (enabled !== true) return Object.assign(async () => null, { close() {} });
  if (!(publicKey instanceof KeyObject) || publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519' ||
      typeof pageId !== 'string' || !/^page_[a-f0-9]{32}(?![\s\S])/u.test(pageId) ||
      typeof verifyPrivateDirectory !== 'function' || typeof now !== 'function') {
    throw new TypeError('Trusted segmented attachment host unavailable');
  }

  const route = target && Object.freeze({ ...target });
  const lifetime = new AbortController();
  const attempts = new Map();
  let active;
  let busy = false;

  function ticketFor(ticket) {
    const claims = verifyInboundHandoffTicket(publicKey, ticket, now());
    return claims?.pageId === pageId && routeFields.every(field => claims[field] === route[field]) ? claims : null;
  }

  function clearTransfer(transfer) {
    if (!transfer || transfer !== active) return;
    active = undefined;
    clearTimeout(transfer.timer);
    transfer.bytes.fill(0);
  }

  const write = createHostLocalAttachmentWriter({
    enabled: true, directory, target: route, now,
    async readApproval(lookup, { signal }) {
      const transfer = active;
      if (!transfer || transfer.key !== attachmentKey(lookup) || signal?.aborted ||
          await verifyPrivateDirectory(directory, { signal }) !== true || signal?.aborted || active !== transfer) return null;
      const claims = ticketFor(transfer.ticket);
      if (!claims) return null;
      const { name, byteCount, sha256, expiresAt } = claims;
      return { ...lookup, ...route, name, byteCount, sha256, expiresAt };
    },
  });

  async function collect(input, { signal } = {}) {
    if (busy || lifetime.signal.aborted) {
      onStage?.('receiver_rejected', undefined, 'session_unavailable');
      return null;
    }
    busy = true;
    let transfer;
    let chunk;
    let trace;
    let reason = 'arguments_or_session';
    try {
      if (active && now() >= active.expiresAt) clearTransfer(active);
      if (active && input?.ticket === active.ticket) transfer = active;
      if ((active && !transfer) || signal?.aborted || !validateSegmentInput(input)) return null;
      const { ticket, offset, data } = input;
      const claims = ticketFor(ticket);
      reason = 'ticket_or_scope';
      if (!claims) return null;
      trace = createHash('sha256').update('dotbridge:personal-receipt:v1\n' + claims.eventId).digest('hex').slice(0, 16);
      reason = 'sequence';
      if (offset !== (transfer?.nextOffset ?? 0) || offset >= claims.byteCount) return null;
      reason = 'encoding';
      const length = Math.min(segmentedChunkBytes, claims.byteCount - offset);
      if (data.length !== 4 * Math.ceil(length / 3)) return null;
      chunk = Buffer.from(data, 'base64');
      if (chunk.length !== length || chunk.toString('base64') !== data) return null;

      reason = 'deadline';
      const remaining = claims.expiresAt - now();
      if (!Number.isSafeInteger(remaining) || remaining <= 0) return null;
      const deadline = AbortSignal.timeout(remaining);
      const lease = AbortSignal.any(signal ? [lifetime.signal, deadline, signal] : [lifetime.signal, deadline]);
      if (!transfer) {
        reason = 'reservation_or_directory';
        const key = attachmentKey(claims);
        const at = now();
        for (const [attempted, expiresAt] of attempts) if (expiresAt <= at) attempts.delete(attempted);
        if (attempts.has(key) || attempts.size >= maxRecentAttempts ||
            await verifyPrivateDirectory(directory, { signal: lease }) !== true || lease.aborted || !ticketFor(ticket)) return null;

        // A receiver that cannot confirm the outcome keeps the original attempt reserved until the ticket expires.
        attempts.set(key, claims.expiresAt);
        if (lease.aborted || !ticketFor(ticket)) return null;

        const expiresAt = claims.expiresAt;
        transfer = { key, ticket, expiresAt, nextOffset: 0, bytes: Buffer.alloc(claims.byteCount) };
        active = transfer;
        const armed = transfer;
        transfer.timer = setTimeout(() => clearTransfer(armed), Math.max(0, expiresAt - now()));
        transfer.timer.unref();
        onStage?.('receiver_started', trace);
      }

      reason = 'session_unavailable';
      if (lease.aborted || active !== transfer) return null;
      transfer.bytes.set(chunk, offset);
      transfer.nextOffset = offset + length;
      if (transfer.nextOffset < claims.byteCount) {
        const nextOffset = transfer.nextOffset;
        transfer = undefined;
        reason = null;
        return { outcome: 'accepted', nextOffset };
      }

      const { eventId, attachmentId, name, byteCount, sha256 } = claims;
      const saved = await write({ eventId, attachmentId }, { name, byteCount, sha256, bytes: transfer.bytes }, { signal: lease });
      reason = 'commit_unavailable';
      if (!saved || lease.aborted) return null;
      reason = null;
      onStage?.('receiver_saved', trace);
      return { outcome: 'saved', ...saved };
    } catch {
      reason = 'internal';
      return null;
    } finally {
      if (reason) onStage?.('receiver_rejected', trace, reason);
      chunk?.fill(0);
      clearTransfer(transfer);
      busy = false;
    }
  }

  Object.assign(collect, createSignedOriginalRequests({
    ticketFor, directory, target: route, verifyPrivateDirectory, now, onStage,
  }));
  collect.close = () => {
    lifetime.abort();
    clearTransfer(active);
    attempts.clear();
  };
  return collect;
}

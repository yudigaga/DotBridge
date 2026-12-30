import { createHash, randomUUID } from 'node:crypto';
import { emitReplyDiagnostic } from './reply-diagnostics.js';
import { isRecord, isUuid, matchesKeys } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { eventArtifactBytes, selectedOriginalBytes, selectedHandoffBudgetMs } from './attachment-limits.mjs';
import { isAttachmentName, maxPrivateFileBytes } from './private-file-store.mjs';

import { commonAttachmentType } from './attachment-types.mjs';
import { ownerImageName } from './attachment-content.mjs';

const sourceMaxAgeMs = 2 * 60_000;
const contextMaxAgeMs = 24 * 60 * 60_000;
const approvalMaxAgeMs = 10 * 60_000;
const approvalKeys = ['id', 'kind', 'bindingKey', 'name', 'bytes', 'sha256', 'expiresAt'];
const approvalIdPattern = /^[A-Za-z0-9_-]{16,96}$(?![\s\S])/u;
const isToken = (value) => typeof value === 'string' && value.length > 0 && value.length <= 4096 && !/[^\x21-\x7e]/u.test(value);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function paired(qr) {
  const binding = ownerPeerBinding({ accountId: qr?.botId, botId: qr?.botId, senderId: qr?.scannerId });
  if (!binding || !isUuid(qr.pairingId) || !isToken(qr.botToken)) return null;
  return { binding, pairingId: qr.pairingId, bindingKey: sha256(JSON.stringify([qr.pairingId, binding])), botToken: qr.botToken };
}

export function ownerAttachmentBindingKey(qr) {
  return paired(qr)?.bindingKey ?? null;
}

function stillPaired(first, next) {
  return next?.bindingKey === first.bindingKey && next.botToken === first.botToken;
}

function incomingId(message) {
  const value = message.message_id;
  const id = Number.isSafeInteger(value) ? String(value) : value;
  return typeof id === 'string' && /^[1-9][0-9]{0,19}$(?![\s\S])/u.test(id) &&
    BigInt(id) <= 18446744073709551615n ? id : null;
}

function eligibleInbound(message, binding, startedAt, now, ownerFiles) {
  if (!isRecord(message) || message.from_user_id !== binding.senderId || message.to_user_id !== binding.botId ||
      (message.group_id !== undefined && message.group_id !== '') || message.message_type !== 1 ||
      (message.message_state !== undefined && message.message_state !== 2) || message.delete_time_ms ||
      Object.hasOwn(message, 'ref_msg') || !Number.isSafeInteger(startedAt) ||
      !Number.isSafeInteger(message.create_time_ms) || message.create_time_ms <= startedAt ||
      message.create_time_ms > now || now - message.create_time_ms > sourceMaxAgeMs ||
      !Array.isArray(message.item_list) || message.item_list.length !== 1) return false;
  const [item] = message.item_list;
  return isRecord(item) && item.is_completed !== false && !Object.hasOwn(item, 'ref_msg') &&
    (item.type === 4 && (ownerFiles ? commonAttachmentType(item.file_item?.file_name) : isAttachmentName(item.file_item?.file_name)) ||
      item.type === 2 && isRecord(item.image_item) ||
      ownerFiles && item.type === 5 && isRecord(item.video_item));
}

function imageName(bytes) {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return 'image.jpg';
  if (bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image.png';
  return null;
}

function outboundContext(context, binding, now) {
  const current = ownerPeerBinding(context?.binding);
  return context?.chatType === 'direct' && current && current.accountId === binding.accountId &&
    current.botId === binding.botId && current.senderId === binding.senderId &&
    Number.isSafeInteger(context.observedAt) && context.observedAt > 0 &&
    context.observedAt <= now && now - context.observedAt <= contextMaxAgeMs && isToken(context.contextToken);
}

// Compose in the privileged Peer process. The approval reader is an independently
// authorized native attachment adapter. A token from chat text is not that adapter.
export function createPersonalFileBridge({
  loadPairing, loadContext, readApprovedFile, store, transport, now = Date.now, eventArtifacts = false,
  selectedOriginals = false, ownerFiles = false, stageOriginalFile,
}) {
  const receiving = new Set();
  const fileLimit = eventArtifacts === true ? eventArtifactBytes : maxPrivateFileBytes;
  const selected = eventArtifacts === true && selectedOriginals === true;

  async function receive(message, { startedAt, pairingId, signal, eventAttachment, stillAuthorized } = {}) {
    let key;
    try {
      const first = paired(await loadPairing());
      const acceptedAt = now();
      if (signal?.aborted || !first || first.pairingId !== pairingId ||
          !eligibleInbound(message, first.binding, startedAt, acceptedAt, ownerFiles)) return { outcome: 'rejected' };
      const sourceId = incomingId(message);
      if (!sourceId) return { outcome: 'rejected' };
      const expected = eventArtifacts === true ? eventAttachment : undefined;
      const ref = { bindingKey: expected?.scopeKey ?? first.bindingKey, direction: 'inbound',
        id: expected?.id ?? sourceId };
      const reception = first.bindingKey + ':' + sourceId;
      if (receiving.has(reception) || store.has(ref)) return { outcome: 'duplicate' };
      receiving.add(reception);
      key = reception;
      const [item] = message.item_list;
      const declaredName = item.type === 4 ? item.file_item.file_name : item.type === 5 ? 'video.mp4' : null;
      if (ownerFiles && declaredName && !expected && typeof stageOriginalFile === 'function') {
        const authorized = async () => stillPaired(first, paired(await loadPairing())) && !signal?.aborted &&
          Boolean(eligibleInbound(message, first.binding, startedAt, acceptedAt, ownerFiles));
        const attachment = await stageOriginalFile(item, { name: declaredName, signal, stillAuthorized: authorized });
        return attachment ? { outcome: 'staged', attachment } : { outcome: 'rejected' };
      }
      const bytes = await transport.download(item, { signal, expectedFileBytes: expected?.byteCount });
      if (!Buffer.isBuffer(bytes) || !stillPaired(first, paired(await loadPairing())) ||
          signal?.aborted || !eligibleInbound(message, first.binding, startedAt, now(), ownerFiles)) return { outcome: 'rejected' };
      const name = declaredName ?? (ownerFiles ? ownerImageName(bytes) : imageName(bytes));
      if (!name) return { outcome: 'rejected' };
      if (expected && (name !== expected.name || bytes.length !== expected.byteCount ||
          sha256(bytes) !== expected.sha256 || await stillAuthorized?.() !== true || signal?.aborted)) {
        return { outcome: 'rejected' };
      }
      const attachment = store.park({ ...ref, name, bytes });
      return attachment ? { outcome: 'staged', attachment } : { outcome: 'rejected' };
    } catch { return { outcome: 'intake_unavailable' }; }
    finally { if (key) receiving.delete(key); }
  }

  async function sendApproved(id, { signal, stillAuthorized, expectedAttachment, diagnostic } = {}) {
    if (typeof readApprovedFile !== 'function') return { outcome: 'native_attachment_unavailable' };
    if (typeof id !== 'string' || !approvalIdPattern.test(id) || signal?.aborted) return { outcome: 'rejected' };
    let consumed = false;
    let ownedOriginal;
    const reject = code => {
      emitReplyDiagnostic(diagnostic, 'attachment_peer', 'rejected', code);
      return { outcome: 'rejected' };
    };
    try {
      const first = paired(await loadPairing());
      if (!first) return reject('binding_mismatch');
      const approved = await readApprovedFile(id);
      if (approved === null) return { outcome: 'rejected' };
      if (!matchesKeys(approved, approvalKeys) || approved.kind !== 'owner-native-file' || approved.id !== id ||
          approved.bindingKey !== first.bindingKey) return reject('original_unavailable');
      const { name, sha256: expectedDigest, expiresAt, bytes: source } = approved;
      if (!isAttachmentName(name, { allowApk: eventArtifacts, allowMp4: selected }) || !Number.isSafeInteger(expiresAt) ||
          !Buffer.isBuffer(source) || source.length === 0 ||
          expiresAt - now() > (selected ? selectedHandoffBudgetMs(source.length) : approvalMaxAgeMs) ||
          source.length > (selected ? selectedOriginalBytes : fileLimit)) return reject('original_mismatch');
      if (expectedAttachment !== undefined &&
          (expectedAttachment?.name !== name || expectedAttachment?.sha256 !== expectedDigest)) return reject('original_mismatch');
      // Take exclusive ownership of a large private original without keeping a second copy.
      if (selected && source.length > fileLimit && source.length === source.buffer.byteLength) {
        ownedOriginal = Buffer.from(source.buffer.transfer());
      }
      const bytes = ownedOriginal ?? Buffer.from(source);
      if (sha256(bytes) !== expectedDigest) return reject('original_mismatch');
      const context = await loadContext();
      const eligible = async () => (stillAuthorized === undefined ||
        typeof stillAuthorized === 'function' && await stillAuthorized() === true) &&
        stillPaired(first, paired(await loadPairing())) && outboundContext(context, first.binding, now()) &&
        expiresAt > now() && !signal?.aborted;
      if (!await eligible()) return reject('authorization_rejected');
      const ref = { bindingKey: first.bindingKey, direction: 'outbound', id };
      if (store.has(ref)) return { outcome: 'duplicate' };
      let captured;
      if (selected && (bytes.length > fileLimit || /\.mp4$/iu.test(name))) {
        captured = store.claimSelected({ bindingKey: first.bindingKey, id, name, bytes });
        if (!captured) return reject('store_rejected');
      } else {
        if (!store.park({ ...ref, name, bytes })) return reject('store_rejected');
        captured = store.consumeOutbound({ bindingKey: first.bindingKey, id });
      }
      if (!captured) return { outcome: 'duplicate' };
      consumed = true;
      emitReplyDiagnostic(diagnostic, 'attachment_peer', 'ready', 'original_claimed');
      const remaining = expiresAt - now();
      if (remaining <= 0 || signal?.aborted || captured.sha256 !== expectedDigest || captured.name !== name) {
        emitReplyDiagnostic(diagnostic, 'attachment_peer', 'rejected',
          remaining <= 0 || signal?.aborted ? 'authorization_rejected' : 'claim_mismatch');
        return { outcome: 'rejected' };
      }
      const deadline = AbortSignal.timeout(remaining);
      const result = await transport.sendFile({
        botToken: first.botToken, contextToken: context.contextToken, toUserId: first.binding.senderId,
        name: captured.name, bytes: captured.bytes, clientId: randomUUID(),
        signal: signal ? AbortSignal.any([signal, deadline]) : deadline, stillAuthorized: eligible,
      });
      return { outcome: ['submitted', 'rejected', 'unknown'].includes(result?.outcome) ? result.outcome : 'unknown' };
    } catch { return { outcome: consumed ? 'unknown' : 'rejected' }; }
    finally { ownedOriginal?.fill(0); }
  }

  return { receive, sendApproved };
}

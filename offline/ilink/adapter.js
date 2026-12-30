import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

import { isRecord, isUuid, matchesKeys, readJson } from '../../src/http.js';
import { submitBoundWechatReply } from '../../wechat/reply.js';
import { splitReply } from './reply-parts.js';
import { isOwnerPeer, wechatScopeKeys } from '../../wechat/scope.js';
import { emitReplyDiagnostic, IlinkSendError } from './reply-diagnostics.js';
import { classifySendResult, isNativeMessageId as validMessageId, isUnknownReplyIsolationCandidate } from './send-result.js';
import { peerBuildCommand } from './peer-build-source.mjs';

const pairingPrefix = '点桥配对 ';
const pairingTtlMs = 5 * 60_000;
const inboundMaxAgeMs = 2 * 60_000;
// Keep accepted owner replies aligned with the Worker's payload and in-flight claim windows.
const ownerReplyWindowMs = 5 * 60_000;
const replyClaimMs = 15_000;
const maxClockSkewMs = 5_000;
const maxOriginals = 256;
// The Worker claim lasts 15 seconds. Keep time to report the outcome.
const multipartSendBudgetMs = replyClaimMs - 1_000;
const mediaKeys = ['image_item', 'voice_item', 'file_item', 'video_item', 'tool_call_start_item', 'tool_call_result_item'];
const deniedQuotes = new Set(['quote_unavailable', 'quote_project_conflict', 'manual_trigger_required', 'payload_too_large']);

const deny = (code) => ({ ok: false, code });
const validOpaque = (value, max = 256) =>
  typeof value === 'string' && value.length > 0 && value.length <= max && !/[^\x21-\x7e]/u.test(value);
const hasMedia = (item) => mediaKeys.some((key) => item[key] != null);

async function verified(verify, ...args) {
  try { return await verify?.(...args); } catch { return null; }
}

function voiceQuery(transcript) {
  const query = transcript?.trim().replace(/[。？?]$/u, '').trim();
  if (/^(?:请)?(?:查一下|查看|查询)?点桥(?:的)?状态(?:怎么样)?$/u.test(query)) return '点桥状态';
  if (/^(?:请)?(?:查一下|查看|查询)?(?:(?:当前|最近|现在)的?)?任务(?:的)?进度(?:怎么样)?$|^(?:现在)?有几个任务在跑$/u.test(query)) return '任务进度';
  return '请用文字提问';
}

function validateDirect(event, now, allowVoice) {
  const peer = isOwnerPeer(event);
  const bindingKeys = wechatScopeKeys(event);
  if (!isRecord(event) || event.kind !== 'live' || event.chatType !== 'direct' ||
      !bindingKeys.every((key) => validOpaque(event[key])) || event.botId === event.senderId ||
      (peer && (event.accountId !== event.botId || Object.hasOwn(event, 'conversationId')))) return null;
  const raw = event.message;
  if (!isRecord(raw) || raw.from_user_id !== event.senderId ||
      ((peer || raw.to_user_id !== undefined) && raw.to_user_id !== event.botId) ||
      (peer && Object.hasOwn(raw, 'conversationId')) ||
      (raw.group_id !== undefined && raw.group_id !== '') || raw.message_type !== 1 ||
      (raw.message_state !== undefined && raw.message_state !== 2) || raw.delete_time_ms ||
      !validMessageId(raw.message_id) || !Number.isSafeInteger(raw.create_time_ms) ||
      raw.create_time_ms <= now - inboundMaxAgeMs || raw.create_time_ms > now + maxClockSkewMs ||
      !Array.isArray(raw.item_list) || raw.item_list.length !== 1) return null;
  const [item] = raw.item_list;
  if (!isRecord(item) || item.is_completed === false) return null;
  const voice = item.type === 3;
  let text;
  if (voice) {
    if (!allowVoice || !peer || item.ref_msg !== undefined || item.text_item !== undefined ||
        mediaKeys.some(key => key !== 'voice_item' && item[key] != null) || !isRecord(item.voice_item)) return null;
    const transcript = item.voice_item.text;
    if (transcript != null && (typeof transcript !== 'string' || Buffer.byteLength(transcript) > 8192 ||
        transcript.includes(pairingPrefix))) return null;
    // Neither untrusted transcription nor media locators enter the ordinary command parser.
    text = voiceQuery(transcript);
  } else {
    text = item.text_item?.text;
    if (item.type !== 1 || hasMedia(item) || typeof text !== 'string' || !text.trim() ||
        Buffer.byteLength(text) > 8192) return null;
  }
  const binding = Object.fromEntries(bindingKeys.map((key) => [key, event[key]]));
  const reference = item.ref_msg === undefined ? undefined : projectReference(item.ref_msg, peer);
  if (reference === null || (!peer && reference?.unavailable)) return null;
  return {
    binding, text, voice, reference, sourceId: raw.message_id, occurredAt: raw.create_time_ms,
    contextToken: typeof raw.context_token === 'string' ? raw.context_token : null,
  };
}

function attachmentReferenceShape(ref) {
  const shape = (value) => value === undefined ? 'absent' : value === null ? 'null'
    : Array.isArray(value) ? 'array' : isRecord(value) ? 'record' : 'scalar';
  const declaredType = (value) => {
    switch (value) {
      case undefined: return 'absent';
      case 0: return 'none';
      case 1: return 'text';
      case 2: return 'image';
      case 3: return 'voice';
      case 4: return 'file';
      case 5: return 'video';
      default: return Number.isInteger(value) ? 'other_integer' : 'other_value';
    }
  };
  const item = isRecord(ref) ? ref.message_item : undefined;
  return {
    reference: shape(ref),
    item: shape(item),
    itemType: declaredType(isRecord(item) ? item.type : undefined),
    partialText: isRecord(ref) && ref.partial_text !== undefined,
    textItem: isRecord(item) && item.text_item !== undefined,
    media: isRecord(item) ? mediaKeys.filter((key) => item[key] != null) : [],
  };
}

function projectReference(ref, peer) {
  if (!isRecord(ref)) return { value: {}, sourceIds: [], unavailable: true, attachmentIssue: 'unsupported_shape' };
  const item = ref.message_item;
  const normalizeId = id => peer && typeof id === 'string' ? id.trim() || undefined : id;
  const serverId = normalizeId(ref.svr_id);
  const itemId = normalizeId(item?.msg_id);
  const nativeIds = [serverId, itemId, ref.message_id, ref.msg_id].filter((id) => id !== undefined);
  const sourceIds = nativeIds.filter(validMessageId);
  const text = item?.text_item?.text;
  const { start, end, startindex, endindex, quotemd5 } = ref.partial_text ?? {};
  if ([text, start, end, quotemd5].some((value) => typeof value === 'string' && value.includes(pairingPrefix))) return null;
  const [quotedId] = nativeIds;
  const allowedMedia = item?.type === 2 ? 'image_item' : item?.type === 4 ? 'file_item' :
    item?.type === 5 ? 'video_item' : null;
  // WeChat can replace a media reference with a NONE item containing its native ID and inert metadata.
  const idOnlyNoneItem = isRecord(item) && item.type === 0 &&
    (serverId !== undefined || itemId !== undefined) &&
    Object.keys(item).every((key) => ['type', 'msg_id', 'create_time_ms', 'update_time_ms', 'is_completed',
      'button_item_list', 'at_bot_username_list'].includes(key)) &&
    [item.create_time_ms, item.update_time_ms].every((value) => value === undefined ||
      Number.isSafeInteger(value) || typeof value === 'string' && /^[0-9]{1,20}$(?![\s\S])/u.test(value)) &&
    (item.is_completed === undefined || typeof item.is_completed === 'boolean') &&
    [item.button_item_list, item.at_bot_username_list].every((value) =>
      value === undefined || Array.isArray(value) && value.length === 0);
  const compatibleAttachmentShape =
    ref.partial_text === undefined &&
    (item === undefined || isRecord(item) && item.text_item === undefined &&
      (item.type === undefined || allowedMedia || idOnlyNoneItem) && !mediaKeys.some((key) => item[key] != null && key !== allowedMedia));
  let attachmentIssue;
  if (!nativeIds.length) attachmentIssue = 'missing_id';
  else if (sourceIds.length !== nativeIds.length) attachmentIssue = 'invalid_id';
  else if (nativeIds.some((id) => id !== quotedId)) attachmentIssue = 'conflicting_ids';
  else if (!compatibleAttachmentShape) attachmentIssue = 'unsupported_shape';
  const attachment = {
    attachmentMessageId: attachmentIssue ? null : quotedId,
    attachmentIssue,
    attachmentMedia: Boolean(allowedMedia || item?.image_item != null || item?.file_item != null || item?.video_item != null),
  };
  const unavailable = () => ({ value: {}, sourceIds, unavailable: true, ...attachment });
  if (attachmentIssue === 'invalid_id' || attachmentIssue === 'conflicting_ids') return unavailable();
  // An inert NONE placeholder can identify a cached reply after attachment lookup misses.
  if (peer && idOnlyNoneItem && !attachmentIssue) return { value: { svr_id: quotedId }, sourceIds, ...attachment };
  const projected = {};
  if (serverId !== undefined) projected.svr_id = serverId;
  if (item !== undefined) {
    if (!isRecord(item) || hasMedia(item) || (item.type !== undefined && item.type !== 1)) return unavailable();
    if (text !== undefined && (typeof text !== 'string' || item.type === undefined && (!peer || !serverId && !itemId))) return unavailable();
    projected.message_item = {
      ...(item.type !== undefined || text !== undefined ? { type: 1 } : {}),
      ...(itemId !== undefined ? { msg_id: itemId } : {}),
      ...(text !== undefined ? { text_item: { text } } : {}),
    };
  }
  if (ref.partial_text !== undefined) {
    if (![start, end, quotemd5].every((value) => typeof value === 'string') ||
        ![startindex, endindex].every(Number.isSafeInteger)) return unavailable();
    projected.partial_text = { start, end, startindex, endindex, quotemd5 };
  }
  return { value: projected, sourceIds, ...attachment };
}

function workerEnvelope({ binding, sourceId, occurredAt, text, voice, reference }, enrollmentSourceId, attachmentReference) {
  if (reference?.sourceIds.includes(enrollmentSourceId)) return null;
  return {
    kind: 'live', chatType: 'direct', ...binding,
    ...(attachmentReference ? { attachmentReference } : {}),
    message: {
      message_id: sourceId, message_type: 1, create_time_ms: occurredAt,
      from_user_id: binding.senderId, to_user_id: binding.botId,
      item_list: [voice ? { type: 3, voice_item: { text } } :
        { type: 1, text_item: { text }, ...(reference ? { ref_msg: attachmentReference ? {} : reference.value } : {}) }],
    },
  };
}

function containedSecret(value, ...secrets) {
  const json = JSON.stringify(value);
  return secrets.some((secret) => json.includes(JSON.stringify(secret).slice(1, -1)));
}

function exactChallenge(text, nonce) {
  const expected = Buffer.from(pairingPrefix + nonce);
  const actual = Buffer.from(text);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function fragmentAttemptId(eventId, index) {
  // Keep the established UUID format without sending the internal event ID itself.
  const bytes = createHash('sha256').update(eventId + ':' + index).digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}

// Compose these callbacks only in the privileged host. verifyScan must authenticate the
// result of that exact QR attempt. verifyDirect must independently authenticate a live
// one-to-one route and its original message. Owner-peer scope is only valid for the
// existing confirmed personal mailbox with one private chat per owner and Bot.
// A decoded QR poll or getUpdates response by itself cannot fulfill these contracts.
export function createIlinkAdapter({
  ownerId, authenticateOwner, verifyScan, verifyDirect, credentialStore, workerRequest, sendText, replyDiagnostic,
  rememberOwnerContext, rememberAttachmentContext, attestBuildSource, resolveAttachmentReference,
  attachmentReferenceDiagnostic, verifyUnknownReplyIsolation, allowVoice = false, typing, now = Date.now,
}) {
  let pending = null;
  let paired = false;
  const originals = new Map();

  function expirePairing(attempt) {
    if (pending !== attempt) return;
    clearTimeout(attempt.timer);
    attempt.scan = null;
    pending = null;
  }

  function activePairing() {
    if (pending && !pending.completing && pending.expiresAt <= now()) expirePairing(pending);
    return pending;
  }

  async function beginPairing(request) {
    const actor = await verified(authenticateOwner, request);
    if (!validOpaque(ownerId) || actor?.ownerId !== ownerId) return deny('owner_required');
    if (typeof verifyScan !== 'function' || typeof verifyDirect !== 'function') return deny('provider_unavailable');
    if (activePairing()) return deny('pairing_in_progress');
    try {
      if (await credentialStore.load() || paired) return deny('already_paired');
    } catch { return deny('state_unavailable'); }
    if (activePairing()) return deny('pairing_in_progress');
    const startedAt = now();
    const attempt = {
      id: randomUUID(), nonce: randomBytes(32).toString('base64url'), startedAt,
      expiresAt: startedAt + pairingTtlMs, scan: null, completing: false,
    };
    attempt.timer = setTimeout(() => {
      if (!attempt.completing) expirePairing(attempt);
    }, pairingTtlMs).unref();
    pending = attempt;
    return { ok: true, pairingId: attempt.id, challenge: pairingPrefix + attempt.nonce, expiresAt: attempt.expiresAt };
  }

  async function confirmScan(pairingId, evidence) {
    const attempt = activePairing();
    if (!attempt || attempt.id !== pairingId || attempt.scan || attempt.completing) return deny('pairing_unavailable');
    const scan = await verified(verifyScan, evidence, pairingId);
    if (activePairing() !== attempt || attempt.scan || attempt.completing) return deny('pairing_unavailable');
    if (!scan || scan.pairingId !== pairingId || scan.status !== 'confirmed' ||
        !validOpaque(scan.ilink_user_id) || !validOpaque(scan.ilink_bot_id) ||
        scan.ilink_user_id === scan.ilink_bot_id || !validOpaque(scan.bot_token, 4096)) return deny('scan_rejected');
    attempt.scan = { senderId: scan.ilink_user_id, botId: scan.ilink_bot_id, botToken: scan.bot_token };
    return { ok: true, state: 'awaiting_direct' };
  }

  function cancelPairing(pairingId) {
    if (pending?.id === pairingId && !pending.completing) expirePairing(pending);
  }

  async function completePairing({ binding, sourceId, occurredAt, reference, text }) {
    const attempt = activePairing();
    const scan = attempt?.scan;
    if (isOwnerPeer(binding) || !scan || attempt.completing || occurredAt < attempt.startedAt ||
        binding.senderId !== scan.senderId || binding.botId !== scan.botId || binding.accountId !== scan.botId ||
        reference !== undefined || !exactChallenge(text, attempt.nonce)) return deny('pairing_rejected');
    attempt.completing = true;
    try {
      const created = await credentialStore.create({ binding, botToken: scan.botToken, enrollmentSourceId: sourceId });
      paired = true;
      return created ? { ok: true, state: 'paired' } : deny('already_paired');
    } catch { return deny('state_unavailable'); }
    finally { expirePairing(attempt); }
  }

  function getOriginal(sourceId) {
    const original = originals.get(sourceId);
    if (original && original.expiresAt <= now()) {
      originals.delete(sourceId);
      return null;
    }
    return original;
  }

  async function acceptInbound(evidence) {
    const envelope = await verified(verifyDirect, evidence);
    const event = validateDirect(envelope, now(), allowVoice);
    if (!event) return deny('source_rejected');
    let saved;
    try { saved = await credentialStore.load(); } catch { return deny('state_unavailable'); }
    if (!saved) return completePairing(event);
    const { binding, sourceId, occurredAt, contextToken, text } = event;
    const bindingKeys = wechatScopeKeys(binding);
    const peer = isOwnerPeer(binding);
    if (!isRecord(saved.binding) || peer !== isOwnerPeer(saved.binding) ||
        (peer && !matchesKeys(saved.binding, bindingKeys)) ||
        !bindingKeys.every((key) => binding[key] === saved.binding[key])) return deny('source_rejected');
    if (sourceId === saved.enrollmentSourceId || text.includes(pairingPrefix)) return deny('pairing_message');
    if (!validOpaque(contextToken, 4096)) return deny('context_unavailable');
    let delivery = workerEnvelope(event, saved.enrollmentSourceId);
    if (!delivery || Buffer.byteLength(JSON.stringify(delivery)) > 8192 ||
        containedSecret(delivery, contextToken, saved.botToken)) return deny('source_rejected');
    const expiresAt = Math.min(occurredAt, now()) + inboundMaxAgeMs;
    if (expiresAt <= now()) return deny('source_rejected');
    if (getOriginal(sourceId)) return deny('duplicate');
    if (originals.size >= maxOriginals) return deny('intake_busy');
    const entry = { expiresAt, original: null };
    originals.set(sourceId, entry);
    const traceAttachment = peer && typeof attachmentReferenceDiagnostic === 'function' &&
      (event.reference?.attachmentMedia ||
        /(?:交给|转交|交到|交进|交付)/u.test(text) && /(?:附件|文件|原件|日志|压缩包)/u.test(text));
    let attachmentOutcome = event.reference ? event.reference.attachmentIssue : 'missing_reference';
    let apiReferenceRejected = false;
    try {
      const quotedId = event.reference?.attachmentMessageId;
      if (quotedId) attachmentOutcome = !resolveAttachmentReference ? 'resolver_unavailable' :
        quotedId === sourceId ? 'self_reference' : 'staged_miss';
      if (peer && quotedId && quotedId !== sourceId && resolveAttachmentReference) {
        const attachmentId = await verified(resolveAttachmentReference, { binding, sourceId: quotedId });
        if (isUuid(attachmentId) && attachmentId.length === 36) {
          const linked = workerEnvelope(event, saved.enrollmentSourceId, attachmentId);
          if (Buffer.byteLength(JSON.stringify(linked)) <= 8192 && !containedSecret(linked, contextToken, saved.botToken)) {
            delivery = linked;
            attachmentOutcome = 'linked';
          } else {
            attachmentOutcome = 'envelope_rejected';
          }
        }
      }
      let proof;
      if (peer && attestBuildSource && text === peerBuildCommand) {
        proof = await verified(attestBuildSource, envelope, delivery);
        if (!proof) return deny('source_rejected');
      }
      const response = await workerRequest('/personal/inbound', delivery, proof);
      const result = await readJson(response, 1024);
      if (response.status === 409 && result?.code === 'duplicate') return deny('duplicate');
      if (event.voice && response.status === 409 && (result?.error === 'unsupported_media' ||
          result?.error === 'voice_unavailable' || result?.code === 'voice_unavailable')) return deny('source_rejected');
      if (peer && event.reference && response.status === 409 && matchesKeys(result, ['error']) && deniedQuotes.has(result.error)) {
        apiReferenceRejected = true;
        return deny('source_rejected');
      }
      if (peer && text === peerBuildCommand && response.status === 409 &&
          matchesKeys(result, ['error']) && result.error === 'peer_build_source_unavailable') {
        return deny('source_rejected');
      }
      if (peer && response.status === 409 &&
          matchesKeys(result, ['error']) && result.error === 'acceptance_filtered') {
        if (originals.get(sourceId) === entry) originals.delete(sourceId);
        return deny('source_rejected');
      }
      if (peer && response.status === 409 &&
          ((matchesKeys(result, ['error']) && result.error === 'project_delivery_unavailable') ||
           (matchesKeys(result, ['error', 'knownNames']) &&
            (result.error === 'unknown_project' || result.error === 'project_conflict') &&
            Array.isArray(result.knownNames) && result.knownNames.length <= 32 &&
            result.knownNames.every((name) => typeof name === 'string' && name.length > 0 && name.length <= 64)))) {
        if (getOriginal(sourceId) === entry) originals.delete(sourceId);
        return deny('project_rejected');
      }
      if (response.status !== 202 || result?.ok !== true || !isUuid(result.id)) return deny('intake_rejected');
      if (peer && event.reference && typeof replyDiagnostic === 'function') {
        const ref = envelope.message.item_list[0].ref_msg;
        const shape = attachmentReferenceShape(ref);
        const code = event.reference.attachmentIssue;
        try {
          replyDiagnostic({ stage: 'reference_projection', at: now(),
            trace: createHash('sha256').update('dotbridge:personal-receipt:v1\n' + result.id).digest('hex').slice(0, 16),
            type: shape.itemType, partial: shape.partialText,
            serverId: typeof ref?.svr_id === 'string' && Boolean(ref.svr_id.trim()),
            itemId: typeof ref?.message_item?.msg_id === 'string' && Boolean(ref.message_item.msg_id.trim()),
            outcome: delivery.attachmentReference ? 'linked' : !event.reference.unavailable ? 'projected'
              : code === 'invalid_id' || code === 'conflicting_ids' ? code : 'unavailable' });
        } catch { /* Optional diagnostics cannot change the accepted event. */ }
      }
      if (originals.get(sourceId) === entry && (peer || expiresAt > now())) {
        if (peer) entry.expiresAt = now() + ownerReplyWindowMs + replyClaimMs;
        entry.original = { ...binding, sourceId, eventId: result.id, contextToken, expiresAt: entry.expiresAt };
        if (peer && response.headers.get('X-DotBridge-Typing') === '1') {
          typing?.start(result.id, contextToken);
        }
        if (peer && !event.voice && typeof rememberAttachmentContext === 'function') {
          void Promise.resolve().then(() => rememberAttachmentContext({
            binding: { ...binding }, eventId: result.id, sourceId, contextToken, observedAt: occurredAt,
            ...(text.endsWith('【原生视频】') ? { nativeVideo: true } : {}),
            ...(proof && result.peerBuildReserved === true ? { peerBuild: true } : {}),
          })).catch(() => {});
        }
        if (peer && !event.voice && rememberOwnerContext) {
          const { accountId, botId, senderId } = binding;
          void Promise.resolve().then(() => rememberOwnerContext({
            binding: { accountId, botId, senderId }, chatType: 'direct', observedAt: occurredAt, contextToken,
          })).catch(() => {});
        }
      }
      return { ok: true, eventId: result.id };
    } catch { return deny('intake_unavailable'); }
    finally {
      if (traceAttachment) {
        try {
          attachmentReferenceDiagnostic({
            stage: 'attachment_reference', outcome: attachmentOutcome, apiReferenceRejected,
            ...(attachmentOutcome === 'unsupported_shape' && {
              shape: attachmentReferenceShape(envelope.message.item_list[0].ref_msg),
            }),
          });
        } catch { /* Diagnostics cannot affect intake or delivery. */ }
      }
      if (originals.get(sourceId) === entry) {
        setTimeout(() => {
          if (originals.get(sourceId) === entry) originals.delete(sourceId);
        }, Math.max(1, entry.expiresAt - now())).unref();
      }
    }
  }

  async function report(log, path, data, ...isolationStates) {
    let response;
    try { response = await workerRequest(path, data); }
    catch {
      emitReplyDiagnostic(log, 'reply_report', 'unconfirmed', 'worker_unreachable');
      throw new Error('reply_result_unavailable');
    }
    const status = response?.status;
    if (Number.isInteger(status) && status !== 200) {
      emitReplyDiagnostic(log, 'reply_report', 'unconfirmed', 'worker_http_error', status);
      throw new Error('reply_result_unavailable');
    }
    let acknowledgement;
    try { if (status === 200) acknowledgement = await readJson(response, 1024); }
    catch { /* Treat invalid and unreadable bodies as unconfirmed. */ }
    if (acknowledgement?.ok !== true || (isolationStates.length !== 0 &&
        (!matchesKeys(acknowledgement, ['ok', 'isolation']) || !isolationStates.includes(acknowledgement.isolation)))) {
      emitReplyDiagnostic(log, 'reply_report', 'unconfirmed', 'worker_invalid_response');
      throw new Error('reply_result_unavailable');
    }
    return acknowledgement;
  }

  async function replyOnce() {
    let saved, claim, claimRequestedAt;
    try {
      saved = await credentialStore.load();
      if (!saved) return { outcome: 'unpaired' };
      claimRequestedAt = now();
      const response = await workerRequest('/personal/replies/claim');
      if (response.status === 204) return { outcome: 'idle' };
      if (response.status !== 200) return { outcome: 'claim_unavailable' };
      claim = await readJson(response, isOwnerPeer(saved.binding) ? 8192 : 4096);
    } catch { return { outcome: 'claim_unavailable' }; }

    const trace = isUuid(claim?.eventId)
      ? createHash('sha256').update('dotbridge:personal-receipt:v1\n' + claim.eventId).digest('hex').slice(0, 16)
      : undefined;
    const log = row => replyDiagnostic?.({ ...row, trace, at: now() });
    let isolationCandidate = false;
    let taskQuestion = false;
    let replyParts;
    let emptyReceipt;
    let isolation;
    const reply = await submitBoundWechatReply({
      binding: saved.binding, claim, now,
      async lookupOriginal({ sourceId }) {
        const original = getOriginal(sourceId)?.original;
        if (!original || original.eventId !== claim.eventId) return null;
        if (isOwnerPeer(original) && claimRequestedAt >= original.expiresAt - replyClaimMs) return null;
        return original;
      },
      async takePermit(data) {
        const permit = await workerRequest('/personal/replies/check', data);
        taskQuestion = permit.headers.get('X-DotBridge-Task-Question') === '1';
        return permit.status === 204;
      },
      async submitText({ senderId, sourceId, contextToken, text }) {
        typing?.finish(claim.eventId);
        const entry = getOriginal(sourceId);
        if (!entry?.original || entry.original.eventId !== claim.eventId ||
            containedSecret(text, contextToken, saved.botToken)) return { outcome: 'failed' };
        entry.original = null;
        const segments = splitReply(text);
        const parts = [];
        const multipart = segments.length > 1;
        const deadline = Math.min(entry.expiresAt, claimRequestedAt + multipartSendBudgetMs);
        const remaining = deadline - now();
        if (multipart && remaining <= 0) return { outcome: 'failed' };
        const signal = multipart ? AbortSignal.timeout(remaining) : undefined;
        const containsSecret = (id) => containedSecret(id, contextToken, saved.botToken);
        for (const [index, part] of segments.entries()) {
          if (signal && (signal.aborted || now() >= deadline)) return { outcome: 'failed' };
          const body = { msg: {
            from_user_id: '', to_user_id: senderId, client_id: multipart ? fragmentAttemptId(claim.eventId, index) : randomUUID(),
            message_type: 2, message_state: 2, context_token: contextToken,
            item_list: [{ type: 1, text_item: { text: part } }],
          } };
          let result;
          try { result = await sendText({ botToken: saved.botToken, body, ...(signal ? { signal } : {}) }); }
          catch (error) {
            const typed = error instanceof IlinkSendError;
            isolationCandidate = taskQuestion && !multipart && isOwnerPeer(saved.binding) &&
              typeof verifyUnknownReplyIsolation === 'function' && typed && ['timeout', 'network_error'].includes(error.code);
            emitReplyDiagnostic(log, 'reply_transport', 'unknown',
              typed ? error.code : 'unclassified', typed ? error.httpStatus : undefined);
            return { outcome: 'unknown' };
          }
          const acknowledgement = classifySendResult(result, sourceId, containsSecret, (outcome, code) => {
            emitReplyDiagnostic(log, 'reply_provider', outcome, code, undefined, result);
            if (!multipart && outcome === 'unknown' && code === 'provider_status_absent') {
              emptyReceipt = Object.hasOwn(result, 'errmsg') ? 'empty_errmsg' : 'empty_object';
            }
          });
          if (!multipart) {
            isolationCandidate = typeof verifyUnknownReplyIsolation === 'function' && isOwnerPeer(saved.binding) &&
              isUnknownReplyIsolationCandidate(result, sourceId, containsSecret);
            return acknowledgement;
          }
          if (acknowledgement.outcome !== 'submitted') return acknowledgement;
          if (acknowledgement.replyId) parts.push({ replyId: acknowledgement.replyId, length: part.length });
        }
        const unique = new Set(parts.map(p => p.replyId)).size;
        if (unique === segments.length) replyParts = parts;
        if (multipart) {
          try {
            log({ stage: 'reply_parts', total: segments.length, withId: parts.length, unique,
              outcome: replyParts ? 'complete' : unique < parts.length ? 'duplicate_id' : 'missing_id' });
          } catch { /* Never retry a send on a diagnostic failure. */ }
        }
        return { outcome: 'submitted' };
      },
      async recordResult(data) {
        typing?.finish(data.eventId);
        if (isolationCandidate && data.outcome === 'unknown') {
          if (!emptyReceipt) {
            await report(log, '/personal/replies/result', { ...data, outcome: 'isolated_unknown_v2' }, 'pending');
          }
          if (await verifyUnknownReplyIsolation() !== true) {
            emitReplyDiagnostic(log, 'reply_report', 'unconfirmed', 'worker_session_unready');
            throw new Error('reply_result_unavailable');
          }
          if (emptyReceipt) {
            await report(log, '/personal/replies/result',
              { ...data, outcome: 'isolated_empty_v3', reason: emptyReceipt }, 'empty_recorded');
            isolation = 'released';
            emitReplyDiagnostic(log, 'reply_report', 'acknowledged', 'worker_isolation_confirmed');
            return;
          }
          const claimProof = { eventId: data.eventId, claimId: data.claimId };
          await report(log, '/personal/replies/isolation-confirm', claimProof, 'confirmed');
          const release = await report(log, '/personal/replies/isolation-release', claimProof, 'released', 'circuit_open');
          isolation = release.isolation;
          emitReplyDiagnostic(log, 'reply_report', 'acknowledged',
            isolation === 'circuit_open' ? 'worker_circuit_open' : 'worker_isolation_confirmed');
          return;
        }
        await report(log, '/personal/replies/result', replyParts ? { ...data, replyParts } : data);
        emitReplyDiagnostic(log, 'reply_report', 'acknowledged', 'worker_acknowledged');
      },
    });
    if (isolation === 'circuit_open') return { ...reply, circuitOpen: true };
    return isolation === 'released' ? { ...reply, isolated: true } : reply;
  }

  return { beginPairing, confirmScan, cancelPairing, acceptInbound, replyOnce };
}

import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

import { isRecord, isUuid, matchesKeys, readJson } from '../../src/http.js';
import { IlinkSendError } from './reply-diagnostics.js';
import { classifySendResult, isNativeMessageId as nativeId } from './send-result.js';
import { independentOrigin } from '../../runtime/config.mjs';
import { peerBuildSourceHeader } from './peer-build-source.mjs';
import { isPeerBuildProof } from '../../runtime/peer-build-notice.mjs';

const weixinSendUrl = 'https://ilinkai.weixin.qq.com/ilink/bot/sendmessage';
const routes = new Set(['/personal/inbound', '/personal/replies/claim', '/personal/replies/check', '/personal/replies/result']);
const isolationRoutes = new Set(['/personal/replies/isolation-confirm', '/personal/replies/isolation-release']);
const markerPattern = /^点桥：验收 (DB-[a-f0-9]{12})$/u;
const sourceAgeMs = 120_000;
const acceptanceLimitMs = 15 * 60_000;
const attachments = ['image_item', 'voice_item', 'video_item', 'file_item', 'tool_call_start_item', 'tool_call_result_item'];
const visible = (value, cap) => typeof value === 'string' && value.length > 0 &&
  value.length <= cap && !/[^\x21-\x7e]/u.test(value);
const deadline = (signal, limit) => signal ? AbortSignal.any([signal, AbortSignal.timeout(limit)]) : AbortSignal.timeout(limit);

export function replyForMarker(marker) {
  const match = typeof marker === 'string' && markerPattern.exec(marker);
  return match ? '点桥验收通过 ' + match[1] : null;
}

async function expectOrigin(request, url, options, code) {
  const response = await request(new URL(url), {
    method: 'POST', redirect: 'manual', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
    ...options,
  });
  if (response.redirected || (response.status >= 300 && response.status < 400) ||
      (response.url && response.url !== url)) {
    await response.body?.cancel().catch(() => {});
    throw new Error(code);
  }
  return response;
}

export function createOneShotWorkerRequest({ origin, trustedOrigin, adapterKey, request = fetch,
  allowReplyIsolation = false, allowAttachmentIntake = false, allowPeerBuildSource = false }) {
  if (!independentOrigin(origin) || origin !== trustedOrigin || typeof adapterKey !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(adapterKey)) {
    throw new Error('worker_configuration');
  }
  return async (path, data, signal, peerBuildProof) => {
    if (!routes.has(path) && !(allowReplyIsolation && isolationRoutes.has(path)) &&
        !(allowAttachmentIntake && path === '/personal/attachments/inbound')) throw new Error('worker_unavailable');
    try {
      const headers = { Authorization: 'Bearer ' + adapterKey, 'Content-Type': 'application/json' };
      if (peerBuildProof !== undefined) {
        if (allowPeerBuildSource !== true || path !== '/personal/inbound' ||
            !isPeerBuildProof(peerBuildProof)) throw new Error('worker_unavailable');
        headers[peerBuildSourceHeader] = peerBuildProof;
      }
      return await expectOrigin(request, origin + path, {
        headers,
        body: data === undefined ? undefined : JSON.stringify(data), signal: deadline(signal, 12_000),
      }, 'worker_unavailable');
    } catch { throw new Error('worker_unavailable'); }
  };
}

const nativeSendTimeoutCodes = new Set(['UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'ETIMEDOUT']);

function sendIoError(error) {
  const timedOut = [error, error?.cause].some((failure) => nativeSendTimeoutCodes.has(failure?.code) ||
    (failure instanceof DOMException && failure.name === 'TimeoutError'));
  return new IlinkSendError(timedOut ? 'timeout' : 'network_error');
}

async function readSupplierResult(response, signal) {
  const limit = 8192;
  const reader = response.body?.getReader();
  if (!reader) throw new IlinkSendError('invalid_response', response.status);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const cancelRead = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancelRead, { once: true });
  let size = 0;
  let text = '';
  try {
    signal.throwIfAborted();
    for (;;) {
      const { value, done } = await reader.read().catch((error) => { throw sendIoError(error); });
      signal.throwIfAborted();
      if (done) break;
      size += value.byteLength;
      if (size > limit) throw new IlinkSendError('invalid_response', response.status);
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode(), (key, value, context) =>
      key === 'message_id' && typeof value === 'number' ? context?.source : value);
  } catch (error) {
    cancelRead();
    if (error instanceof IlinkSendError) throw error;
    throw new IlinkSendError('invalid_response', response.status);
  } finally {
    signal.removeEventListener('abort', cancelRead);
    reader.releaseLock();
  }
}

export function createOneShotSender({ request = fetch, timeoutMs = 12_000 } = {}) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 12_000) throw new IlinkSendError('invalid_input');
  return async ({ botToken, body, signal } = {}) => {
    if (!visible(botToken, 4096) || !isRecord(body) || (signal != null && !(signal instanceof AbortSignal))) {
      throw new IlinkSendError('invalid_input');
    }
    let payload;
    try {
      payload = JSON.stringify({ ...body, base_info: { channel_version: '3.0.0-beta-1', bot_agent: 'DotBridge/0.2.0-rc.5' } });
    } catch { throw new IlinkSendError('invalid_input'); }
    if (typeof payload !== 'string') throw new IlinkSendError('invalid_input');
    const localDeadline = AbortSignal.timeout(timeoutMs);
    const bounded = signal ? AbortSignal.any([signal, localDeadline]) : localDeadline;
    try {
      bounded.throwIfAborted();
      let response;
      try {
        response = await request(new URL(weixinSendUrl), {
          method: 'POST', redirect: 'manual', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
          headers: {
            Authorization: 'Bearer ' + botToken, AuthorizationType: 'ilink_bot_token', 'Content-Type': 'application/json',
            'iLink-App-Id': 'bot', 'iLink-App-ClientVersion': '196608',
            'X-WECHAT-UIN': Buffer.from(String(randomBytes(4).readUInt32BE(0)), 'ascii').toString('base64'),
          },
          body: payload, signal: bounded,
        });
      } catch (error) { throw sendIoError(error); }
      if (!response || typeof response.ok !== 'boolean') throw new IlinkSendError('invalid_response');
      const httpRedirect = response.status >= 300 && response.status < 400;
      const redirected = response.redirected || httpRedirect || (response.url && response.url !== weixinSendUrl);
      if (redirected || !response.ok || bounded.aborted) {
        void response.body?.cancel().catch(() => {});
        bounded.throwIfAborted();
        if (redirected) throw new IlinkSendError('redirect_rejected', httpRedirect ? response.status : undefined);
        throw new IlinkSendError('http_error', response.status);
      }
      return await readSupplierResult(response, bounded);
    } catch (error) {
      if (bounded.aborted) {
        const timedOut = localDeadline.aborted && bounded.reason === localDeadline.reason;
        throw new IlinkSendError(timedOut ? 'timeout' : 'aborted');
      }
      if (error instanceof IlinkSendError) throw error;
      throw new IlinkSendError('invalid_response');
    }
  };
}

function selectOriginal(message, binding, acceptance, now) {
  const items = message.item_list;
  const [item] = items;
  if (message.from_user_id !== binding.scannerId || message.to_user_id !== binding.botId ||
      (message.group_id !== undefined && message.group_id !== '') ||
      message.message_type !== 1 || (message.message_state !== undefined && message.message_state !== 2) ||
      (message.delete_time_ms !== undefined && message.delete_time_ms !== 0) ||
      items.length !== 1 || item.type !== 1 || item.ref_msg != null || item.is_completed === false ||
      attachments.some((name) => item[name] != null) || !nativeId(message.message_id) ||
      !Number.isSafeInteger(message.create_time_ms) || message.create_time_ms < acceptance.startedAt ||
      message.create_time_ms > now + 5000 || message.create_time_ms >= acceptance.expiresAt ||
      message.create_time_ms <= now - sourceAgeMs || !visible(message.context_token, 4096)) return null;
  return {
    sourceId: message.message_id, occurredAt: message.create_time_ms, contextToken: message.context_token,
    expiresAt: Math.min(message.create_time_ms + sourceAgeMs, acceptance.expiresAt),
  };
}

async function findOriginal({ binding, acceptance, readUpdates, now }) {
  const remaining = acceptance.expiresAt - now();
  if (remaining <= 0) return { outcome: 'source_timeout' };
  const signal = AbortSignal.timeout(Math.min(65_000, remaining));
  let cursor = '';
  try {
    for (let n = 0; n < 2 && !signal.aborted && now() < acceptance.expiresAt; n++) {
      const batch = await readUpdates({ botToken: binding.botToken, cursor, signal });
      if (now() >= acceptance.expiresAt || signal.aborted) break;
      if (!Array.isArray(batch?.messages) || batch.messages.length > 128) return { outcome: 'source_unavailable' };
      const matching = batch.messages.filter((message) => Array.isArray(message?.item_list) &&
        message.item_list.some((item) => item?.text_item?.text === acceptance.marker));
      if (matching.length > 1) return { outcome: 'source_ambiguous' };
      if (matching.length === 1) {
        const original = selectOriginal(matching[0], binding, acceptance, now());
        return original ? { original } : { outcome: 'source_rejected' };
      }
      cursor = batch.cursor;
    }
  } catch {
    return { outcome: now() >= acceptance.expiresAt || signal.aborted ? 'source_timeout' : 'source_unavailable' };
  }
  return { outcome: 'source_not_received' };
}

async function claimReply(workerRequest, signal, eventId, sourceId, text, live, pause) {
  try {
    while (live()) {
      const response = await workerRequest('/personal/replies/claim', undefined, signal);
      if (response.status === 204) {
        await pause(1500, undefined, { signal });
        continue;
      }
      if (response.status !== 200) return { outcome: 'claim_unavailable', eventId };
      const claim = await readJson(response, 4096);
      if (!matchesKeys(claim, ['eventId', 'claimId', 'sourceId', 'text']) ||
          claim.eventId !== eventId || claim.sourceId !== sourceId || claim.text !== text ||
          !isUuid(claim.claimId)) return { outcome: 'claim_mismatch', eventId };
      return { claimId: claim.claimId };
    }
  } catch {
    return { outcome: live() ? 'claim_unavailable' : 'reply_expired', eventId };
  }
  return { outcome: 'reply_expired', eventId };
}

export async function runOneShot({
  binding, acceptance, attest, readUpdates, workerRequest, sendText, now = Date.now, pause = delay,
}) {
  const expectedReply = replyForMarker(acceptance?.marker);
  const start = now();
  if (!expectedReply || !isUuid(acceptance.acceptanceId) || !Number.isSafeInteger(acceptance.startedAt) ||
      !Number.isSafeInteger(acceptance.expiresAt) || acceptance.startedAt > start || start >= acceptance.expiresAt ||
      acceptance.expiresAt - acceptance.startedAt > acceptanceLimitMs ||
      !visible(binding?.scannerId, 256) || !visible(binding?.botId, 256) || binding.scannerId === binding.botId ||
      !visible(binding?.botToken, 4096)) return { outcome: 'configuration_unavailable' };
  try {
    if (await attest?.(acceptance.marker) !== true) return { outcome: 'owner_not_confirmed' };
  } catch { return { outcome: 'owner_not_confirmed' }; }
  if (now() >= acceptance.expiresAt) return { outcome: 'source_timeout' };
  const selected = await findOriginal({ binding, acceptance, readUpdates, now });
  if (!selected.original) return selected;
  const { sourceId, occurredAt, contextToken, expiresAt } = selected.original;
  const delivery = {
    acceptanceId: acceptance.acceptanceId, accountId: binding.botId, botId: binding.botId, senderId: binding.scannerId,
    sourceId, occurredAt, text: acceptance.marker,
  };
  const containsSecret = (value) => String(value).includes(contextToken) || String(value).includes(binding.botToken);
  if (containsSecret(expectedReply) || Object.values(delivery).some(containsSecret)) return { outcome: 'source_rejected' };
  const remaining = expiresAt - now();
  if (remaining <= 0) return { outcome: 'source_timeout' };
  const signal = AbortSignal.timeout(remaining);
  const live = () => !signal.aborted && now() < expiresAt;
  let eventId;
  try {
    const response = await workerRequest('/personal/inbound', delivery, signal);
    if (response.status !== 202) {
      await response.body?.cancel().catch(() => {});
      return { outcome: response.status >= 400 && response.status < 500 ? 'intake_rejected' : 'intake_unknown' };
    }
    const result = await readJson(response, 1024);
    if (result?.ok !== true || !isUuid(result.id)) return { outcome: 'intake_unknown' };
    eventId = result.id;
  } catch { return { outcome: 'intake_unknown' }; }
  const selectedClaim = await claimReply(workerRequest, signal, eventId, sourceId, expectedReply, live, pause);
  if (!selectedClaim.claimId) return selectedClaim;
  const permit = { eventId, claimId: selectedClaim.claimId };
  try {
    if (!live()) return { outcome: 'reply_expired', eventId };
    const result = await workerRequest('/personal/replies/check', permit, signal);
    if (result.status !== 204) {
      await result.body?.cancel().catch(() => {});
      return { outcome: 'not_permitted', eventId };
    }
  } catch { return { outcome: 'not_permitted', eventId }; }
  if (!live()) return { outcome: 'reply_expired', eventId };

  let submission = { outcome: 'unknown' };
  // The server permit is already spent. There is no path back to the send, including after an uncertain result.
  try {
    const result = await sendText({
      botToken: binding.botToken, signal,
      body: { msg: {
        from_user_id: '', to_user_id: binding.scannerId, client_id: randomUUID(), message_type: 2, message_state: 2,
        item_list: [{ type: 1, text_item: { text: expectedReply } }], context_token: contextToken,
      } },
    });
    submission = classifySendResult(result, sourceId, containsSecret);
  } catch { /* Once attempted, a missing or malformed acknowledgement stays unknown. */ }
  let reported = false;
  try {
    const response = await workerRequest('/personal/replies/result', { ...permit, ...submission }, signal);
    if (response.status === 200) reported = (await readJson(response, 1024)).ok === true;
    else await response.body?.cancel().catch(() => {});
  } catch { /* An unreported result never reopens the send permit. */ }
  return { outcome: submission.outcome, eventId, reported };
}

import { randomBytes } from 'node:crypto';

import { isRecord } from '../../src/http.js';

const endpoint = 'https://ilinkai.weixin.qq.com/ilink/bot/getupdates';
const channelVersion = '3.0.0-beta-1';
const responseLimit = 256 * 1024;
const cursorLimit = 16 * 1024;
const messageLimit = 128;
const maxMessageId = 18_446_744_073_709_551_615n;
const updateFields = ['ret', 'msgs', 'get_updates_buf'];

function isOpaque(value, limit) {
  return typeof value === 'string' && value.length <= limit && !/[^\x21-\x7e]/u.test(value);
}

function unavailable() {
  return new Error('updates_unavailable');
}

class IlinkUpdateError extends Error {
  constructor(code) {
    super(code);
    this.name = 'IlinkUpdateError';
    this.code = code;
  }
}

function validUpdateId(id) {
  return typeof id === 'string' && /^(?:0|[1-9][0-9]{0,19})$(?![\s\S])/.test(id) && BigInt(id) <= maxMessageId;
}

function preserveMessageId(key, value, context) {
  if ((key !== 'message_id' && key !== 'svr_id' && key !== 'msg_id') || typeof value !== 'number') return value;
  // Node 24 exposes the original numeric token even when the JS Number has rounded it.
  return validUpdateId(context?.source) ? context.source : value;
}

async function pollIo(operation, signal) {
  try { return await operation; }
  catch (error) {
    signal.throwIfAborted();
    throw error;
  }
}

async function readUpdateJson(response, signal, setOutcome) {
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let size = 0;
  let text = '';
  try {
    for (;;) {
      setOutcome('transport_failed');
      const { value, done } = await pollIo(reader.read(), signal);
      signal.throwIfAborted();
      setOutcome('json_invalid');
      if (done) return JSON.parse(text + decoder.decode(), preserveMessageId);
      size += value.byteLength;
      if (size > responseLimit) {
        setOutcome('body_too_large');
        throw unavailable();
      }
      text += decoder.decode(value, { stream: true });
    }
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally { reader.releaseLock(); }
}

// The pinned Tencent protocol authenticates this poll with the attempt's bot token.
// It does not authenticate a specific private conversation for the caller.
export function createIlinkUpdateClient({ request = fetch, timeoutMs = 35_000, diagnostic } = {}) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 50_000) throw unavailable();
  async function read({ botToken, cursor = '', signal } = {}) {
    if (!botToken || !isOpaque(botToken, 4096) || !isOpaque(cursor, cursorLimit)) {
      diagnostic?.('poll', 'input_invalid');
      throw new Error('updates_invalid_input');
    }
    diagnostic?.('poll', 'started');
    let outcome = 'transport_failed';
    const deadline = AbortSignal.timeout(timeoutMs);
    try {
      const bounded = signal ? AbortSignal.any([signal, deadline]) : deadline;
      bounded.throwIfAborted();
      const headers = {
        Authorization: 'Bearer ' + botToken,
        AuthorizationType: 'ilink_bot_token',
        'Content-Type': 'application/json',
        'X-WECHAT-UIN': Buffer.from(String(randomBytes(4).readUInt32BE(0)), 'ascii').toString('base64'),
        'iLink-App-Id': 'bot',
        'iLink-App-ClientVersion': String(0x030000),
      };
      const body = JSON.stringify({
        get_updates_buf: cursor,
        base_info: { channel_version: channelVersion, bot_agent: 'DotBridge/0.2.0-rc.5' },
      });
      const response = await pollIo(request(new URL(endpoint), {
        method: 'POST', headers, body, signal: bounded, redirect: 'manual', credentials: 'omit',
        cache: 'no-store', referrerPolicy: 'no-referrer',
      }), bounded);
      const rejected = !response.ok || response.redirected || (response.url && response.url !== endpoint);
      if (rejected || bounded.aborted) {
        void response.body?.cancel().catch(() => {});
        if (rejected) {
          outcome = 'transport_rejected';
          throw unavailable();
        }
        bounded.throwIfAborted();
      }
      const result = await readUpdateJson(response, bounded, value => { outcome = value; });
      bounded.throwIfAborted();
      outcome = 'response_invalid';
      if (!isRecord(result)) throw unavailable();
      if (result.ret === -14 || result.errcode === -14) {
        outcome = 'account_cooldown';
        throw new IlinkUpdateError('account_cooldown');
      }
      if (!updateFields.some((field) => Object.hasOwn(result, field)) ||
          (result.ret !== undefined && result.ret !== 0) ||
          (result.errcode !== undefined && result.errcode !== 0) ||
          (result.get_updates_buf !== undefined && !isOpaque(result.get_updates_buf, cursorLimit))) throw unavailable();
      outcome = 'batch_invalid';
      const messages = result.msgs === undefined ? [] : result.msgs;
      if (!Array.isArray(messages) || messages.length > messageLimit || !messages.every((message) =>
        isRecord(message) && (message.message_id === undefined || validUpdateId(message.message_id)))) throw unavailable();
      outcome = messages.length ? 'completed' : 'empty';
      return { messages, cursor: result.get_updates_buf || cursor };
    } catch (error) {
      if (signal?.aborted) {
        outcome = 'cancelled';
        throw unavailable();
      }
      if (error instanceof IlinkUpdateError) throw error;
      if (deadline.aborted && error === deadline.reason) {
        outcome = 'timed_out';
        return { messages: [], cursor };
      }
      // Transport and parsing errors can contain the token or message text.
      throw unavailable();
    } finally {
      diagnostic?.('poll', outcome);
    }
  }

  return { read };
}

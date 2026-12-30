import { randomBytes } from 'node:crypto';

import { isRecord, readJson } from '../../src/http.js';

const origin = 'https://ilinkai.weixin.qq.com';
const clientVersion = String(0x030000);
const responseLimit = 32 * 1024;
const statuses = new Set([
  'wait', 'scaned', 'confirmed', 'expired', 'scaned_but_redirect',
  'need_verifycode', 'confirmed_but_need_verifycode', 'verify_code_blocked', 'binded_redirect',
]);

function isOpaque(value, limit) {
  return typeof value === 'string' && value.length > 0 && value.length <= limit && !/[^\x21-\x7e]/u.test(value);
}

function unavailable() {
  return new Error('qr_unavailable');
}

// Tencent protocol and headers pinned to openclaw-weixin ffc7ae1 (3.0.0-beta-1).
// Only the validated projection crosses the protocol boundary.
export function createIlinkQrClient({ request = fetch } = {}) {
  async function requestJson(url, { method, body, signal, timeout }) {
    const ioDeadline = AbortSignal.timeout(timeout);
    try {
      const bounded = signal ? AbortSignal.any([signal, ioDeadline]) : ioDeadline;
      if (bounded.aborted) throw unavailable();
      const headers = {
        'iLink-App-Id': 'bot',
        'iLink-App-ClientVersion': clientVersion,
      };
      if (method === 'POST') {
        headers['Content-Type'] = 'application/json';
        headers.AuthorizationType = 'ilink_bot_token';
        headers['X-WECHAT-UIN'] = Buffer.from(String(randomBytes(4).readUInt32BE(0)), 'ascii').toString('base64');
      }
      const response = await request(url, {
        method, headers, body, signal: bounded, redirect: 'manual', credentials: 'omit',
        cache: 'no-store', referrerPolicy: 'no-referrer',
      });
      if (!response.ok || response.redirected || bounded.aborted || (response.url && response.url !== url.href)) {
        void response.body?.cancel().catch(() => {});
        throw unavailable();
      }
      const result = await readJson(response, responseLimit);
      if (bounded.aborted || !isRecord(result) ||
          (result.ret !== undefined && result.ret !== 0) ||
          (result.errcode !== undefined && result.errcode !== 0) ||
          (result.baseurl !== undefined && result.baseurl !== origin && result.baseurl !== origin + '/') ||
          (result.redirect_host !== undefined && !(method === 'GET' && result.status === 'scaned_but_redirect'))) {
        throw unavailable();
      }
      return result;
    } catch {
      // A long poll may expire without a status. Never repeat a PIN submission.
      if (!signal?.aborted && ioDeadline.aborted && method === 'GET' && !url.searchParams.has('verify_code')) {
        return { status: 'wait' };
      }
      // Fetch and upstream errors may contain a QR URL, PIN, or credentials.
      throw unavailable();
    }
  }

  async function issue({ signal } = {}) {
    const url = new URL('/ilink/bot/get_bot_qrcode?bot_type=3', origin);
    const { qrcode: handle, qrcode_img_content: display } = await requestJson(url, {
      method: 'POST', body: JSON.stringify({ local_token_list: [] }), signal, timeout: 10_000,
    });
    if (!isOpaque(handle, 2048) || !isOpaque(display, 2048)) throw unavailable();
    return { handle, display };
  }

  async function poll(handle, { pin, signal } = {}) {
    if (!isOpaque(handle, 2048) || (pin !== undefined && (typeof pin !== 'string' || !/^[0-9]{1,12}$/.test(pin)))) {
      throw new Error('qr_invalid_input');
    }
    const url = new URL('/ilink/bot/get_qrcode_status', origin);
    url.searchParams.set('qrcode', handle);
    if (pin !== undefined) url.searchParams.set('verify_code', pin);
    const result = await requestJson(url, { method: 'GET', signal, timeout: 35_000 });
    const { status, ilink_user_id, ilink_bot_id, bot_token } = result;
    if (!statuses.has(status)) throw unavailable();
    if (status !== 'confirmed') return { status };
    if (!isOpaque(ilink_user_id, 256) || !isOpaque(ilink_bot_id, 256) || ilink_user_id === ilink_bot_id ||
        !isOpaque(bot_token, 4096)) throw unavailable();
    return { status, ilink_user_id, ilink_bot_id, bot_token };
  }

  return { issue, poll };
}

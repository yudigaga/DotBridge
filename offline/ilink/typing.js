import { randomBytes } from 'node:crypto';
import { readJson } from '../../src/http.js';

const baseInfo = { channel_version: '3.0.0-beta-1', bot_agent: 'DotBridge/0.2.0-rc.5' };
const indicatorMs = 30_000;
const refreshMs = 5_000;

// The provider exposes one indicator per conversation. Overlapping requests share it.
export function createTypingIndicator({ request, botToken, senderId, signal, ended, log }) {
  let active;
  let queue = Promise.resolve();
  async function post(method, data) {
    if (ended()) return null;
    const bounded = AbortSignal.any([signal, AbortSignal.timeout(2000)]);
    const url = new URL('https://ilinkai.weixin.qq.com/ilink/bot/' + method);
    const response = await request(url, {
      method: 'POST', redirect: 'manual', credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer',
      headers: {
        Authorization: 'Bearer ' + botToken, AuthorizationType: 'ilink_bot_token', 'Content-Type': 'application/json',
        'iLink-App-Id': 'bot', 'iLink-App-ClientVersion': '196608',
        'X-WECHAT-UIN': Buffer.from(String(randomBytes(4).readUInt32BE(0)), 'ascii').toString('base64'),
      },
      body: JSON.stringify({ ilink_user_id: senderId, ...data, base_info: baseInfo }),
      signal: bounded,
    });
    if (!response.ok || response.redirected || (response.url && response.url !== url.href) || bounded.aborted) {
      await response.body?.cancel();
      return null;
    }
    const result = await readJson(response, 8192);
    return !bounded.aborted && result?.ret === 0 && (result.errcode === undefined || result.errcode === 0)
      ? result : null;
  }

  function clear(session) {
    if (session !== active) return;
    clearTimeout(session.refresh);
    for (const timer of session.pending.values()) clearTimeout(timer);
    active = undefined;
  }

  // Serialize delayed starts and cancellations without waiting in the intake or reply loop.
  function enqueue(session, run) {
    queue = queue.then(run).catch(() => {
      clear(session);
      if (!signal.aborted) log({ stage: 'typing', outcome: 'unavailable' });
    });
  }
  async function pulse(session) {
    if (session !== active) return;
    const ok = await post('sendtyping', { typing_ticket: session.ticket, status: 1 });
    if (session !== active) return;
    if (!ok) throw new Error('typing_unavailable');
    session.refresh = setTimeout(() => enqueue(session, () => pulse(session)), refreshMs).unref();
  }
  function finish(eventId) {
    const session = active;
    if (!session?.pending.has(eventId)) return;
    clearTimeout(session.pending.get(eventId));
    session.pending.delete(eventId);
    if (session.pending.size) return;
    clear(session);
    if (session.ticket) enqueue(session, () => post('sendtyping', { typing_ticket: session.ticket, status: 2 }));
  }
  function start(eventId, contextToken) {
    if (ended() || active?.pending.has(eventId)) return;
    const session = active ??= { pending: new Map() };
    session.pending.set(eventId, setTimeout(() => finish(eventId), indicatorMs).unref());
    if (session.pending.size !== 1) return;
    enqueue(session, async () => {
      if (session !== active) return;
      const config = await post('getconfig', { context_token: contextToken });
      if (session !== active) return;
      const ticket = config?.typing_ticket;
      if (typeof ticket !== 'string' || !ticket || ticket.length > 4096 || /[^\x21-\x7e]/u.test(ticket)) {
        throw new Error('typing_unavailable');
      }
      session.ticket = ticket;
      await pulse(session);
    });
  }
  signal.addEventListener('abort', () => { if (active) clear(active); }, { once: true });
  return { start, finish };
}

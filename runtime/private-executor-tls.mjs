import { createHash, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { TLSSocket } from 'node:tls';
import { isUuid } from '../src/http.js';

const routeId = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);

function privateAddress(address) {
  if (typeof address !== 'string' || address.includes('%')) return false;
  if (isIP(address) === 4) {
    const [first, second] = address.split('.').map(Number);
    return first === 127 || first === 10 || (first === 172 && second >= 16 && second <= 31) ||
      (first === 192 && second === 168);
  }
  if (isIP(address) !== 6) return false;
  const ip = new URL('http://[' + address + ']').hostname.slice(1, -1);
  return ip === '::1' || /^f[cd][0-9a-f]{2}:/u.test(ip);
}

export function createPrivateExecutorTls({ localAddress, peerSpkiSha256, executorId, projectId, threadId }) {
  if (!privateAddress(localAddress) || typeof peerSpkiSha256 !== 'string' ||
      !/^[0-9a-f]{64}$(?![\s\S])/u.test(peerSpkiSha256) || ![executorId, projectId, threadId].every(routeId)) {
    throw new Error('private_executor_tls_configuration');
  }
  const pin = Buffer.from(peerSpkiSha256, 'hex');
  const route = Object.freeze({ executorId, projectId, threadId });

  return socket => {
    function authenticated() {
      if (!(socket instanceof TLSSocket) || socket.destroyed || socket.authorized !== true ||
          socket.localAddress !== localAddress || !privateAddress(socket.remoteAddress)) return false;
      const certificate = socket.getPeerX509Certificate();
      const at = Date.now();
      if (!certificate || !(certificate.validFromDate.getTime() <= at && at < certificate.validToDate.getTime())) return false;
      const publicKey = certificate.publicKey.export({ type: 'spki', format: 'der' });
      return timingSafeEqual(createHash('sha256').update(publicKey).digest(), pin);
    }
    return Object.freeze({
      authenticatePickup() { return authenticated() ? route : null; },
      authenticateExecutor(request) {
        if (!authenticated()) return null;
        // Only the pinned executor may assert metadata from its native dispatch callback.
        const eventId = request?.headers?.get('X-DotBridge-Native-Event');
        const runId = request?.headers?.get('X-DotBridge-Native-Turn');
        return isUuid(eventId) && routeId(runId) ? { ...route, eventId, runId } : null;
      },
    });
  };
}

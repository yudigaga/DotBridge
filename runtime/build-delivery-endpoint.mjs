import { timingSafeEqual, createHash, KeyObject } from 'node:crypto';
import { TLSSocket } from 'node:tls';
import { buildDeliveryIdentity, buildDeliveryMaxBytes, buildDeliveryPrefix, readBuildDeliveryProof } from './build-delivery-proof.mjs';
import { createPinnedArchiveVerifier } from '../offline/ilink/verify-archive.mjs';
import { json } from '../src/http.js';

const producerOps = new Set(['authorize', 'reserve', 'push']);
const peerOps = new Set(['peer-metadata', 'peer-bytes']);
const fingerprint = publicKey => publicKey instanceof KeyObject && publicKey.type === 'public' &&
  publicKey.asymmetricKeyType === 'ed25519' && publicKey.export({ format: 'der', type: 'spki' }).toString('hex');

export function prepareBuildDelivery({ producers, verification, peerPublicKey, executorId, projectId, threadId, approvalId, readyAt,
  requirePeerNotice = false }) {
  if (!Array.isArray(producers) || (producers.length !== 2 &&
      !(producers.length === 1 && producers[0]?.kind === 'host')) ||
      !producers.every(producer => ['codex', 'host'].includes(producer?.kind) && buildDeliveryIdentity(producer.producerId)) ||
      new Set(producers.map(producer => producer.kind)).size !== producers.length ||
      new Set(producers.map(producer => producer.producerId)).size !== producers.length ||
      typeof requirePeerNotice !== 'boolean') throw new Error('build_delivery_identity_invalid');
  const keys = producers.map(producer => fingerprint(producer.publicKey));
  const peerKey = fingerprint(peerPublicKey);
  if (!peerKey || !keys.every(Boolean) || new Set([...keys, peerKey]).size !== keys.length + 1 || !verification) {
    throw new Error('build_delivery_identity_invalid');
  }
  const verifyApk = createPinnedArchiveVerifier(verification);
  const deliveryPolicyId = createHash('sha256').update(JSON.stringify([
    ...producers.map((producer, index) => [producer.kind, producer.producerId, keys[index]]).sort(),
    peerKey, verification.expectedSignerSha256, ...(requirePeerNotice ? ['peer-notice'] : []),
  ])).digest('hex');
  return { target: { executorId, projectId, threadId, approvalId, readyAt, peerPublicKey, deliveryPolicyId, requirePeerNotice },
    peerPublicKey, verifyApk,
    producers: producers.map(({ producerId, kind, publicKey }) => Object.freeze({ producerId, kind, publicKey })) };
}

export function createBuildDeliveryEndpoint({ origin, adapterKey, authority, policy }) {
  const adapter = Buffer.from('Bearer ' + adapterKey);
  const unavailable = () => json({ error: 'build_delivery_unavailable' }, 409);
  const missing = () => json({ error: 'not_found' }, 404);
  const denied = () => json({ error: 'unauthorized' }, 401);

  return async (request, headers, readBody) => {
    const { socket, url, method } = request;
    if (!(socket instanceof TLSSocket) || socket.localAddress !== '127.0.0.1' || socket.remoteAddress !== '127.0.0.1') return missing();
    const operation = url.slice(buildDeliveryPrefix.length);
    const fromPeer = peerOps.has(operation);
    const next = operation === 'next' && policy.target.requirePeerNotice;
    if (!(fromPeer || next || producerOps.has(operation))) return missing();
    if (method !== 'POST') return json({ error: 'method_not_allowed' }, 405, { Allow: 'POST' });
    if (headers.has('Origin')) return denied();
    if (fromPeer) {
      const provided = Buffer.from(headers.get('Authorization') ?? '');
      if (provided.length !== adapter.length || !timingSafeEqual(provided, adapter)) return denied();
    }
    const meta = readBuildDeliveryProof({ origin, operation, headers, ...policy });
    if (!meta) return denied();
    if (!fromPeer && (meta.projectId !== policy.target.projectId || meta.threadId !== policy.target.threadId)) return unavailable();
    const record = { ...meta };
    delete record.issuedAt;
    if (operation === 'push') {
      if (headers.get('Content-Type') !== 'application/octet-stream') return json({ error: 'expected_binary' }, 415);
      const bytes = await readBody(request, Math.min(meta.byteCount, buildDeliveryMaxBytes));
      if (bytes.length !== meta.byteCount || createHash('sha256').update(bytes).digest('hex') !== meta.sha256 ||
          await policy.verifyApk(bytes) !== true || !readBuildDeliveryProof({ origin, operation, headers, ...policy })) return unavailable();
      const receipt = await authority.commit(record, bytes);
      return receipt ? json(receipt, 201) : unavailable();
    }
    await readBody(request, 0);
    if (next) {
      const notice = await authority.next(record);
      const cache = { 'Cache-Control': 'no-store' };
      return notice ? json({ notice }, 200, cache) : new Response(null, { status: 204, headers: cache });
    }
    if (operation === 'authorize') {
      const source = await authority.authorize(record);
      return source ? json(source) : unavailable();
    }
    if (operation === 'reserve') {
      const receipt = await authority.reserve(record);
      return receipt ? json(receipt, 201) : unavailable();
    }
    const includeBytes = operation === 'peer-bytes';
    const ready = await authority.read(meta.eventId, { includeBytes });
    if (!ready) return unavailable();
    return includeBytes ? new Response(Buffer.from(ready.file.bytes), { headers: {
      'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'Content-Length': String(ready.file.byteCount),
    } }) : json(ready);
  };
}

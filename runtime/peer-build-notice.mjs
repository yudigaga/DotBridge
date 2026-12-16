import { createHash, KeyObject, randomUUID, sign, verify } from 'node:crypto';
import { independentOrigin } from './config.mjs';
import { isUuid, matchesKeys } from '../src/http.js';

const fields = ['eventId', 'issuedAt', 'sourceDigest', 'signature'];
const identity = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const noticeEnvelope = /^[A-Za-z0-9_-]{86}\.[A-Za-z0-9_-]{1,512}$(?![\s\S])/u;
const digest = value => createHash('sha256').update(value).digest('hex');
const publicTime = (issuedAt, now) => Number.isSafeInteger(issuedAt) && issuedAt > 0 &&
  Number.isSafeInteger(now) && issuedAt > now - 120_000 && issuedAt <= now;

function payload({ origin, approvalId, executorId, projectId, threadId }, { eventId, issuedAt, sourceDigest }) {
  if (!independentOrigin(origin) || ![approvalId, executorId, projectId, threadId].every(identity) ||
      typeof eventId !== 'string' || eventId.length !== 36 || !isUuid(eventId) ||
      typeof sourceDigest !== 'string' || !/^[a-f0-9]{64}$/.test(sourceDigest)) return null;
  return Buffer.from(JSON.stringify(['dotbridge/peer-build-notice/v1', origin, approvalId, executorId,
    projectId, threadId, ':app:assembleRelease', eventId, issuedAt, sourceDigest]));
}

export function addPeerBuildNotice(scope, proof, issuedAt) {
  const notice = { eventId: randomUUID(), issuedAt, sourceDigest: digest(proof) };
  const bytes = payload(scope, notice);
  const signature = sign(null, bytes, scope.privateKey).toString('base64url');
  return proof + '.' + Buffer.from(JSON.stringify({ ...notice, signature })).toString('base64url');
}

export function verifyPeerBuildNotice(scope, notice, now = Date.now()) {
  if (!matchesKeys(notice, fields) || !publicTime(notice.issuedAt, now) ||
      typeof notice.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(notice.signature) ||
      !(scope.publicKey instanceof KeyObject) || scope.publicKey.type !== 'public' ||
      scope.publicKey.asymmetricKeyType !== 'ed25519') return null;
  const bytes = payload(scope, notice);
  const signature = Buffer.from(notice.signature, 'base64url');
  return bytes && signature.toString('base64url') === notice.signature && verify(null, bytes, scope.publicKey, signature)
    ? Object.freeze({ ...notice }) : null;
}

export function readPeerBuildProof(scope, encoded) {
  if (typeof encoded !== 'string' || !noticeEnvelope.test(encoded)) return null;
  const [proof, noticeBase64] = encoded.split('.');
  const raw = Buffer.from(noticeBase64, 'base64url');
  if (raw.toString('base64url') !== noticeBase64) return null;
  let notice;
  try { notice = JSON.parse(raw.toString('utf8')); } catch { return null; }
  const verified = verifyPeerBuildNotice(scope, notice);
  return verified?.sourceDigest === digest(proof) ? { proof, notice: verified } : null;
}

export function isPeerBuildProof(value) {
  return typeof value === 'string' && (/^[A-Za-z0-9_-]{86}$(?![\s\S])/u.test(value) || noticeEnvelope.test(value));
}

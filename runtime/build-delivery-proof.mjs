import { KeyObject, sign, verify } from 'node:crypto';
import { isUuid, matchesKeys } from '../src/http.js';
import { isAttachmentName } from '../offline/ilink/private-file-store.mjs';
import { independentOrigin } from './config.mjs';

export const buildDeliveryPrefix = '/personal/build-delivery/';
export const buildDeliveryMaxBytes = 10 * 1024 * 1024;
const metadataHeader = 'X-DotBridge-Delivery-Metadata';
const proofHeader = 'X-DotBridge-Delivery-Proof';
const liveMs = 30_000;
const common = ['eventId', 'kind', 'producerId', 'projectId', 'threadId', 'runId', 'issuedAt'];
const noticeRequest = ['kind', 'producerId', 'projectId', 'threadId', 'issuedAt'];
const result = ['itemId', 'fileId', 'versionId', 'name', 'byteCount', 'sha256', 'createdAt'];
const fieldsByOperation = {
  next: noticeRequest, authorize: common, reserve: common, push: [...common, ...result],
  'peer-metadata': ['eventId', 'issuedAt'], 'peer-bytes': ['eventId', 'issuedAt'],
};
const isTime = value => Number.isSafeInteger(value) && value > 0;
export const buildDeliveryIdentity = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const isDigest = value => typeof value === 'string' && /^[0-9a-f]{64}$(?![\s\S])/u.test(value);
const keyType = (key, type) => key instanceof KeyObject && key.type === type && key.asymmetricKeyType === 'ed25519';
const peerOperation = operation => operation === 'peer-metadata' || operation === 'peer-bytes';

function canonical(operation, meta) {
  const fields = Object.hasOwn(fieldsByOperation, operation) && fieldsByOperation[operation];
  if (!fields || !matchesKeys(meta, fields) || !isTime(meta.issuedAt)) return null;
  if (operation === 'next') {
    if (meta.kind !== 'host' || ![meta.producerId, meta.projectId, meta.threadId].every(buildDeliveryIdentity)) return null;
  } else if (!isUuid(meta.eventId) || meta.eventId.length !== 36) return null;
  if (!peerOperation(operation) && (!['codex', 'host'].includes(meta.kind) ||
      ![meta.producerId, meta.projectId, meta.threadId].every(buildDeliveryIdentity) ||
      (operation !== 'next' && !buildDeliveryIdentity(meta.runId)))) return null;
  if (operation === 'push' && (!buildDeliveryIdentity(meta.itemId) || !/^[A-Za-z0-9_-]{1,128}$(?![\s\S])/u.test(
      typeof meta.fileId === 'string' ? meta.fileId : '') || !isDigest(meta.sha256) || meta.versionId !== 'sha256-' + meta.sha256 ||
      !isAttachmentName(meta.name, { allowApk: true }) || !meta.name.toLowerCase().endsWith('.apk') ||
      !Number.isSafeInteger(meta.byteCount) || meta.byteCount <= 0 || meta.byteCount > buildDeliveryMaxBytes ||
      !isTime(meta.createdAt) || meta.createdAt > meta.issuedAt)) return null;
  return Buffer.from(JSON.stringify(Object.fromEntries(fields.map(field => [field, meta[field]]))));
}

function signedBytes(origin, operation, encoded) {
  return Buffer.from(JSON.stringify(['dotbridge/build-delivery/v1', 'POST', origin + buildDeliveryPrefix + operation, encoded]));
}

function signer(origin, privateKey, validate) {
  if (!independentOrigin(origin) || !keyType(privateKey, 'private')) throw new Error('build_delivery_identity_invalid');
  return (operation, metadata) => {
    if (!validate(operation, metadata)) throw new Error('build_delivery_scope_invalid');
    const payload = canonical(operation, metadata);
    if (!payload) throw new Error('build_delivery_metadata_invalid');
    const encoded = payload.toString('base64url');
    return new Headers({ [metadataHeader]: encoded,
      [proofHeader]: sign(null, signedBytes(origin, operation, encoded), privateKey).toString('base64url') });
  };
}

export function createBuildDeliverySigner({ origin, producerId, kind, privateKey }) {
  return signer(origin, privateKey, (op, value) => (op === 'next' || op === 'authorize' || op === 'reserve' || op === 'push') &&
    value?.kind === kind && value.producerId === producerId);
}

export function createBuildDeliveryPeerSigner({ origin, privateKey }) {
  return signer(origin, privateKey, peerOperation);
}

export function readBuildDeliveryProof({ origin, operation, headers, producers, peerPublicKey, now = Date.now() }) {
  try {
    const encoded = headers.get(metadataHeader);
    const proof = headers.get(proofHeader);
    if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]{1,4096}$(?![\s\S])/u.test(encoded) ||
        typeof proof !== 'string' || !/^[A-Za-z0-9_-]{86}$(?![\s\S])/u.test(proof)) return null;
    const meta = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    const payload = canonical(operation, meta);
    if (!payload || payload.toString('base64url') !== encoded || meta.issuedAt < now - liveMs || meta.issuedAt > now + 2000) return null;
    const key = peerOperation(operation) ? peerPublicKey :
      producers.find(producer => producer.kind === meta.kind && producer.producerId === meta.producerId)?.publicKey;
    const signature = Buffer.from(proof, 'base64url');
    return keyType(key, 'public') && signature.toString('base64url') === proof &&
      verify(null, signedBytes(origin, operation, encoded), key, signature) ? Object.freeze(meta) : null;
  } catch { return null; }
}

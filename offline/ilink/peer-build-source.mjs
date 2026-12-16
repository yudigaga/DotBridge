import { KeyObject, sign, verify } from 'node:crypto';
import { independentOrigin } from '../../runtime/config.mjs';
import { addPeerBuildNotice } from '../../runtime/peer-build-notice.mjs';
import { isRecord, matchesKeys } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { isNativeMessageId } from './send-result.js';

export const peerBuildSourceHeader = 'X-DotBridge-Peer-Build-Source';
export const peerBuildCommand = '#示例项目 构建给我';
const scopeKeys = ['approvalId', 'projectId', 'threadId', 'executorId'];
const envelopeKeys = ['kind', 'chatType', 'routeKind', 'accountId', 'botId', 'senderId', 'message'];
const projectedKeys = ['message_id', 'message_type', 'create_time_ms', 'from_user_id', 'to_user_id', 'item_list'];
const sourceKeys = new Set([...projectedKeys, 'message_state', 'context_token', 'group_id', 'delete_time_ms']);
const sourceItemKeys = new Set(['type', 'text_item', 'is_completed']);

function onlyKeys(object, keys) {
  return isRecord(object) && Object.keys(object).every((key) => keys.has(key));
}

function validProofConfig(config, kind) {
  const key = config?.[kind + 'Key'];
  return key instanceof KeyObject && key.type === kind && key.asymmetricKeyType === 'ed25519' &&
    independentOrigin(config.origin) && scopeKeys.every((field) => typeof config[field] === 'string' &&
      /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(config[field]));
}

function ownerEnvelope(value) {
  if (!matchesKeys(value, envelopeKeys) || value.kind !== 'live' || value.chatType !== 'direct' ||
      value.routeKind !== 'owner-peer') return false;
  return Boolean(ownerPeerBinding({ accountId: value.accountId, senderId: value.senderId, botId: value.botId }));
}

function exactText(item) {
  return item?.type === 1 && matchesKeys(item.text_item, ['text']) && item.text_item.text === peerBuildCommand;
}

function validProjected(delivery) {
  if (!ownerEnvelope(delivery)) return false;
  const m = delivery.message;
  return matchesKeys(m, projectedKeys) && m.message_type === 1 && isNativeMessageId(m.message_id) &&
    Number.isSafeInteger(m.create_time_ms) && m.create_time_ms > 0 && m.from_user_id === delivery.senderId &&
    m.to_user_id === delivery.botId && Array.isArray(m.item_list) && m.item_list.length === 1 &&
    matchesKeys(m.item_list[0], ['type', 'text_item']) && exactText(m.item_list[0]);
}

function sameOriginal(envelope, delivery, readyAt, now) {
  if (!ownerEnvelope(envelope) || !validProjected(delivery) ||
      !['accountId', 'senderId', 'botId'].every(key => envelope[key] === delivery[key])) return false;
  const raw = envelope.message;
  if (!onlyKeys(raw, sourceKeys) || raw.message_type !== 1 || raw.message_state !== 2 ||
      raw.from_user_id !== envelope.senderId || raw.to_user_id !== envelope.botId ||
      (Object.hasOwn(raw, 'group_id') && raw.group_id !== '') ||
      (Object.hasOwn(raw, 'delete_time_ms') && raw.delete_time_ms !== 0) ||
      typeof raw.context_token !== 'string' || !/^[\x21-\x7e]{1,4096}$(?![\s\S])/u.test(raw.context_token) ||
      raw.message_id !== delivery.message.message_id || raw.create_time_ms !== delivery.message.create_time_ms ||
      !Number.isSafeInteger(readyAt) || !Number.isSafeInteger(now) || raw.create_time_ms <= readyAt ||
      raw.create_time_ms <= now - 120_000 || raw.create_time_ms > now ||
      !Array.isArray(raw.item_list) || raw.item_list.length !== 1) return false;
  const item = raw.item_list[0];
  return onlyKeys(item, sourceItemKeys) && (!Object.hasOwn(item, 'is_completed') || item.is_completed === true) &&
    exactText(item);
}

function proofBytes(config, {bindingKey, subscriptionId, delivery}) {
  if (typeof bindingKey !== 'string' || !/^[0-9a-f]{64}$(?![\s\S])/u.test(bindingKey) ||
      typeof subscriptionId !== 'string' || !/^sub_[0-9a-f]{64}$(?![\s\S])/u.test(subscriptionId) ||
      !validProjected(delivery)) return null;
  // The request's complete projection is signed before its JSON serialization on the same transport.
  return Buffer.from(JSON.stringify(['dotbridge/peer-build-source/v1', config.origin + '/personal/inbound',
    ':app:assembleRelease', ...scopeKeys.map(key => config[key]), bindingKey, subscriptionId, delivery]));
}

export function createPeerBuildAttestor(config) {
  if (!validProofConfig(config, 'private')) throw new Error('peer_build_source_configuration');
  const pinned = Object.freeze({ ...config });
  return (source) => {
    if (!sameOriginal(source.envelope, source.delivery, source.readyAt, source.now)) return null;
    const data = proofBytes(pinned, source);
    if (!data) return null;
    const proof = sign(null, data, pinned.privateKey).toString('base64url');
    return pinned.requirePeerNotice ? addPeerBuildNotice(pinned, proof, source.now) : proof;
  };
}

export function verifyPeerBuildSource(config, input) {
  if (!validProofConfig(config, 'public') || typeof input?.proof !== 'string' ||
      !/^[A-Za-z0-9_-]{86}$(?![\s\S])/u.test(input.proof)) return false;
  const signature = Buffer.from(input.proof, 'base64url');
  const data = proofBytes(config, input);
  return data !== null && signature.toString('base64url') === input.proof &&
    verify(null, data, config.publicKey, signature);
}

import { matchesKeys } from '../src/http.js';

const nativeKeys = Object.freeze(['accountId', 'botId', 'senderId', 'conversationId']);
const peerIds = Object.freeze(['accountId', 'botId', 'senderId']);
const peerKeys = Object.freeze(['routeKind', ...peerIds]);
const opaqueId = (value) => typeof value === 'string' && value.length > 0 &&
  value.length <= 256 && !/[^\x21-\x7e]/u.test(value);

export const isOwnerPeer = (binding) => binding?.routeKind === 'owner-peer';
export const wechatScopeKeys = (binding) => isOwnerPeer(binding) ? peerKeys : nativeKeys;

export function ownerPeerBinding(ids) {
  if (!matchesKeys(ids, peerIds) || !peerIds.every((k) => opaqueId(ids[k])) ||
      ids.accountId !== ids.botId || ids.botId === ids.senderId) return null;
  return { routeKind: 'owner-peer', accountId: ids.accountId, botId: ids.botId, senderId: ids.senderId };
}

export function parseOwnerPeerBinding(raw) {
  if (typeof raw !== 'string') return null;
  try { return ownerPeerBinding(JSON.parse(raw)); } catch { return null; }
}

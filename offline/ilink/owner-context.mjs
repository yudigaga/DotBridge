import { createHash } from 'node:crypto';
import { isUuid, matchesKeys } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { openPrivatePeerState } from './peer-poll-state.js';

const maxAgeMs = 24 * 60 * 60 * 1000;
const validToken = (value) => typeof value === 'string' && /^[\x21-\x7e]{1,4096}$/u.test(value);
const validTime = (value) => Number.isSafeInteger(value) && value > 0;
const fresh = (observedAt, now) => validTime(observedAt) && validTime(now) &&
  observedAt <= now && now - observedAt <= maxAgeMs;
const unavailable = () => new Error('Owner context unavailable');

function storedContext(value) {
  if (!matchesKeys(value, ['bindingKey', 'observedAt', 'contextToken']) ||
      typeof value.bindingKey !== 'string' || !/^[a-f0-9]{64}$/u.test(value.bindingKey) ||
      !validTime(value.observedAt) || !validToken(value.contextToken)) throw unavailable();
  return value;
}

export async function openOwnerContext(stateParent, qr, { now = Date.now } = {}) {
  const binding = { accountId: qr?.botId, botId: qr?.botId, senderId: qr?.scannerId };
  const verified = ownerPeerBinding(binding);
  if (!verified || !isUuid(qr.pairingId) || !validToken(qr.botToken)) throw unavailable();
  const key = createHash('sha256').update(JSON.stringify([qr.pairingId, verified, qr.botToken])).digest('hex');
  const store = await openPrivatePeerState(stateParent, 'dotbridge-owner-context', 'latest.json', {
    limit: 8448, parse: storedContext, empty: () => null,
    shouldReplace: (before, next) => !before || before.bindingKey !== key || before.observedAt < next.observedAt,
  });
  return {
    async load() {
      const value = await store.load();
      if (!value || value.bindingKey !== key || !fresh(value.observedAt, now())) return null;
      return { binding: { ...binding }, chatType: 'direct', observedAt: value.observedAt, contextToken: value.contextToken };
    },
    async save(value) {
      if (!matchesKeys(value, ['binding', 'chatType', 'observedAt', 'contextToken']) || value.chatType !== 'direct' ||
          JSON.stringify(ownerPeerBinding(value.binding)) !== JSON.stringify(verified) ||
          !fresh(value.observedAt, now()) || !validToken(value.contextToken)) return false;
      return store.save({ bindingKey: key, observedAt: value.observedAt, contextToken: value.contextToken });
    },
  };
}

// Keep one pending observation while the optional cache writes in the background.
export function ownerContextRecorder(openStore) {
  let busy = false;
  let newest;
  let store;
  async function flush() {
    busy = true;
    try {
      while (newest) {
        const value = newest;
        newest = undefined;
        try {
          store ??= await openStore();
          await store.save(value);
        } catch { /* The verified normal reply stays independent of this cache. */ }
      }
    } finally { busy = false; }
  }
  return (value) => {
    if (!newest || value.observedAt > newest.observedAt) newest = value;
    if (!busy) void flush();
  };
}

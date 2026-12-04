import { isUuid, matchesKeys } from '../src/http.js';
import { isOwnerPeer, ownerPeerBinding, wechatScopeKeys } from './scope.js';

const isWechatId = (id) => typeof id === 'string' && /^[1-9]\d{0,19}$/.test(id) && BigInt(id) <= 18_446_744_073_709_551_615n;
export const wechatTextMaxBytes = 1600;
const ownerReplyMaxBytes = 6400;
const encoder = new TextEncoder();

// Called by the trusted adapter. Lookups and context tokens stay inside that adapter.
export async function submitBoundWechatReply({ binding, claim, lookupOriginal, takePermit, submitText, recordResult, now = Date.now }) {
  const bindingKeys = wechatScopeKeys(binding);
  const peer = isOwnerPeer(binding);
  if (!matchesKeys(binding, bindingKeys) || !bindingKeys.every((key) => typeof binding[key] === 'string' && binding[key].length > 0) ||
      (peer && !ownerPeerBinding({ accountId: binding.accountId, botId: binding.botId, senderId: binding.senderId })) ||
      !matchesKeys(claim, ['sourceId', 'eventId', 'claimId', 'text']) || !isWechatId(claim.sourceId) ||
      !isUuid(claim.eventId) || !isUuid(claim.claimId) || typeof claim.text !== 'string' || !claim.text.trim() ||
      encoder.encode(peer ? JSON.stringify(claim.text) : claim.text).byteLength >
        (peer ? ownerReplyMaxBytes : wechatTextMaxBytes)) return { outcome: 'invalid_claim', reported: false };

  const { sourceId, eventId, claimId, text } = claim;
  async function finish(outcome, replyId) {
    try {
      await recordResult({ eventId, claimId, outcome, ...(replyId ? { replyId } : {}) });
      return { outcome, reported: true };
    } catch {
      return { outcome, reported: false };
    }
  }

  let original;
  try { original = await lookupOriginal({ ...binding, sourceId }); } catch { return finish('failed'); }
  if (!original || original.sourceId !== sourceId || peer !== isOwnerPeer(original) ||
      (peer && Object.hasOwn(original, 'conversationId')) || !bindingKeys.every((key) => original[key] === binding[key]) ||
      !Number.isSafeInteger(original.expiresAt) || original.expiresAt <= now() || typeof original.contextToken !== 'string' ||
      original.contextToken.length === 0 || original.contextToken.length > 4096) return finish('failed');

  try {
    if (await takePermit({ eventId, claimId }) !== true) return { outcome: 'not_permitted', reported: false };
  } catch { return { outcome: 'not_permitted', reported: false }; }
  if (original.expiresAt <= now()) return finish('failed');
  let acknowledgement;
  try { acknowledgement = await submitText({ ...binding, sourceId, contextToken: original.contextToken, text }); }
  catch { return finish('unknown'); }
  if (acknowledgement?.outcome === 'submitted') return finish('submitted', isWechatId(acknowledgement.replyId) ? acknowledgement.replyId : undefined);
  return finish(acknowledgement?.outcome === 'failed' ? 'failed' : 'unknown');
}

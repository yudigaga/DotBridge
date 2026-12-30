import { isRecord, matchesKeys } from '../../src/http.js';

const uint64Max = 18_446_744_073_709_551_615n;
const isolationStatusFields = new Set([
  'ret', 'success', 'errcode', 'errmsg', 'err_code', 'err_msg', 'errno', 'error', 'errors',
  'error_code', 'errorcode', 'error_message', 'errormessage', 'code', 'status',
]);
const sendStatusFields = new Set(['ret', 'success', 'errcode', 'errmsg']);
const emptyErrorField = new Set(['errmsg']);

function hasUndocumentedStatus(result, allowedRootFields) {
  const pending = [result];
  const visited = new Set();
  while (pending.length) {
    const object = pending.pop();
    if (visited.has(object)) continue;
    visited.add(object);
    for (const [name, value] of Object.entries(object)) {
      if (isolationStatusFields.has(name.toLowerCase()) && !(object === result && allowedRootFields.has(name))) return true;
      if (value !== null && typeof value === 'object') pending.push(value);
    }
  }
  return false;
}

export function isNativeMessageId(value) {
  if (typeof value !== 'string' || !/^[1-9][0-9]{0,19}$/.test(value)) return false;
  const id = BigInt(value);
  return id <= uint64Max && id.toString() === value;
}

export function isUnknownReplyIsolationCandidate(result, sourceId, containsSecret) {
  // This is limited to a decoded response from the bound send attempt. Missing status is
  // still unknown. Extra metadata cannot establish submission or a handset delivery result.
  if (!isRecord(result) || Object.getPrototypeOf(result) !== Object.prototype ||
      hasUndocumentedStatus(result, emptyErrorField) ||
      (Object.hasOwn(result, 'errmsg') && result.errmsg !== '')) return false;
  if (!Object.hasOwn(result, 'message_id')) return true;
  return isNativeMessageId(result.message_id) && result.message_id !== sourceId && !containsSecret(result.message_id);
}

export function classifySendResult(result, sourceId, containsSecret, onClassified) {
  const finish = (outcome, code, replyId) => {
    onClassified?.(outcome, code);
    return replyId ? { outcome, replyId } : { outcome };
  };
  // An authenticated ID-only response supplies the native key for the reply cache.
  if (isRecord(result) && Object.getPrototypeOf(result) === Object.prototype) {
    if (matchesKeys(result, ['message_id']) && isNativeMessageId(result.message_id) &&
        result.message_id !== sourceId && !containsSecret(result.message_id)) {
      return finish('submitted', 'provider_status_absent', result.message_id);
    }
    if (matchesKeys(result, []) || (matchesKeys(result, ['errmsg']) && result.errmsg === '')) {
      return finish('unknown', 'provider_status_absent');
    }
  }
  if (!isRecord(result) || !Number.isSafeInteger(result.ret) ||
      (result.success !== undefined && typeof result.success !== 'boolean') ||
      (result.errcode != null && !Number.isSafeInteger(result.errcode))) return finish('unknown', 'invalid_fields');
  const accepted = result.ret === 0;
  if ((result.success !== undefined && result.success !== accepted) ||
      (result.errcode != null && (result.errcode === 0) !== accepted) ||
      (accepted && result.errmsg !== undefined && result.errmsg !== '') ||
      (!accepted && isNativeMessageId(result.message_id)) || hasUndocumentedStatus(result, sendStatusFields)) {
    return finish('unknown', 'contradictory_status');
  }
  if (!accepted) return finish('failed', 'provider_rejected');
  // Tencent accepted the request. Handset delivery remains unverified.
  const replyId = result.message_id;
  if (isNativeMessageId(replyId) && replyId !== sourceId && !containsSecret(replyId)) {
    return finish('submitted', 'provider_accepted', replyId);
  }
  return finish('submitted', 'provider_accepted');
}

const targetFields = ['projectId', 'threadId', 'runId', 'nativeItemId'];
const lookupFields = [...targetFields, 'receiptId'];
const receiptFields = ['receiptId', 'state', 'byteCount', 'sha256', 'expiresAt'];
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value);
const matches = (value, fields) => value && typeof value === 'object' && Object.keys(value).length === fields.length &&
  fields.every(field => Object.hasOwn(value, field));
const same = (left, right, fields) => Boolean(left && right && fields.every(field => left[field] === right[field]));
const pick = (value, fields) => Object.freeze(Object.fromEntries(fields.map(field => [field, value[field]])));
const readSnapshots = new WeakSet();

function readResult(response) {
  if (response?.isError || !Array.isArray(response?.content) || response.content.length !== 1 ||
      response.content[0]?.type !== 'text') return null;
  try { return JSON.parse(response.content[0].text); }
  catch { return null; }
}

export function createNativeCompletedItemReader({ readThread, hostId, projectId, threadId } = {}) {
  if (typeof readThread !== 'function' || ![hostId, projectId, threadId].every(identifier)) {
    throw new TypeError('Authorized original thread reader unavailable');
  }
  return async (target, { signal } = {}) => {
    if (signal?.aborted || !matches(target, targetFields) || !targetFields.every(field => identifier(target[field])) ||
        target.projectId !== projectId || target.threadId !== threadId) return null;
    const response = await readThread({ threadId, hostId, includeTurns: true, includeOutputs: false,
      turnLimit: 10, itemLimit: 100, maxOutputCharsPerItem: 0 }, { signal });
    const data = readResult(response);
    if (signal?.aborted || data?.thread?.id !== threadId || data.thread.hostId !== hostId ||
        data.thread.kind !== 'codex' || !Array.isArray(data.turns)) return null;
    const turns = data.turns.filter(turn => turn?.id === target.runId);
    if (turns.length !== 1) return null;
    const [turn] = turns;
    if (turn.status !== 'completed' || turn.error != null || !Array.isArray(turn.items) ||
        !Number.isSafeInteger(turn.startedAt) || !Number.isSafeInteger(turn.completedAt) ||
        turn.startedAt <= 0 || turn.completedAt < turn.startedAt) return null;
    const items = turn.items.filter(item => item?.id === target.nativeItemId);
    if (items.length !== 1) return null;
    const [item] = items;
    if (item.status !== 'completed') return null;
    const ok = item.type === 'commandExecution' ? item.exitCode === 0
      : item.type === 'dynamicToolCall' ? item.success === true
        : item.type === 'mcpToolCall' && Object.hasOwn(item, 'error') && item.error === null;
    if (!ok) return null;
    return Object.freeze({ threadId, runId: turn.id, status: turn.status, startedAt: turn.startedAt, completedAt: turn.completedAt,
      item: pick(item, ['id', 'type', 'status', ...(item.type === 'commandExecution' ? ['exitCode'] : [])]),
    });
  };
}

export function createReadNativeAttachmentCompletion({ readThread, hostId, projectId, threadId, readClaimBinding,
  now = Date.now } = {}) {
  if (typeof readClaimBinding !== 'function' || typeof now !== 'function') {
    throw new TypeError('Original native claim registry unavailable');
  }
  const readCompleted = createNativeCompletedItemReader({ readThread, hostId, projectId, threadId });

  return async (lookup, { signal, readClaimedReceipt } = {}) => {
    if (signal?.aborted || !matches(lookup, lookupFields) || !lookupFields.every(field => identifier(lookup[field])) ||
        lookup.projectId !== projectId || lookup.threadId !== threadId || typeof readClaimedReceipt !== 'function') return null;
    const scope = pick(lookup, lookupFields);
    async function readClaim() {
      if (signal?.aborted) return null;
      const binding = await readClaimBinding(scope, { signal });
      if (signal?.aborted || !matches(binding, lookupFields) || !same(binding, scope, lookupFields)) return null;
      const value = await readClaimedReceipt();
      const at = now();
      if (signal?.aborted || !value || value.receiptId !== scope.receiptId || value.state !== 'reading' ||
          !Number.isSafeInteger(value.byteCount) || value.byteCount <= 0 || !digest(value.sha256) ||
          !Number.isSafeInteger(at) || at <= 0 || !Number.isSafeInteger(value.expiresAt) || value.expiresAt <= at) return null;
      return pick(value, receiptFields);
    }
    const receipt = await readClaim();
    if (!receipt) return null;
    const native = await readCompleted(pick(scope, targetFields), { signal });
    if (!native || !same(receipt, await readClaim(), receiptFields) || signal?.aborted) return null;
    const claim = Object.freeze({ ...scope, byteCount: receipt.byteCount, sha256: receipt.sha256, versionId: 'sha256-' + receipt.sha256 });
    const evidence = Object.freeze({ claimed: claim, native });
    readSnapshots.add(evidence);
    return evidence;
  };
}

export function isReadOnlyNativeCompletion(evidence) {
  return readSnapshots.has(evidence);
}

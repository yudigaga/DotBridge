import { commonAttachmentType } from '../offline/ilink/attachment-types.mjs';
import { ownerEventDigest } from './attachment-handoff-digest.mjs';
import { batchedChunkBytes, segmentedChunkBytes } from './attachment-handoff-format.mjs';
import { canUseAttachmentBase64, cloudHandoffPayload as payload, inspectAttachmentPart, isAttachmentEventId }
  from './attachment-handoff-source.mjs';
import { createWechatSegmentedOriginal } from './attachment-handoff-transfer.mjs';
import { extractQuotedZipContext } from './attachment-handoff-zip.mjs';

const recordReceipt = 'record_personal_receipt';
const matchAttachment = 'match_personal_inbound_attachment';
const receiverStatus = 'get_wechat_original_intake_status';
const targetFields = ['hostId', 'projectId', 'threadId', 'pageId'];
const attachmentKinds = ['archive', 'image', 'file'];
const readOriginal = 'read_personal_attachment';
const authorize = 'authorize_personal_inbound_handoff';
const collectSegment = 'collect_private_original_segment';
const collectBatch = 'collect_private_original_batch';
const readReceipt = 'get_wechat_original_handoff_receipt';
const readProgress = 'get_wechat_original_handoff_progress';
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function validTarget(target) {
  return record(target) && targetFields.every(key => typeof target[key] === 'string' && target[key].length > 0);
}

async function call(tool, args) {
  if (typeof tool !== 'function') return null;
  try { return await tool(args); }
  catch { return null; }
}

export async function runWechatInboundStageReceipts({
  tools, target, selection, commandEventId = selection?.eventId, expiresAt, inspectSavedOriginal,
  chunkBytes = segmentedChunkBytes, resumable = false, grouped = false, recoverOnly = false, now = Date.now,
} = {}) {
  if (!record(selection) || Object.keys(selection).length !== 2 ||
      ![selection.eventId, selection.attachmentId, commandEventId].every(isAttachmentEventId) ||
      !validTarget(target) ||
      !Number.isSafeInteger(expiresAt) || typeof now !== 'function' || typeof recoverOnly !== 'boolean' ||
      typeof resumable !== 'boolean' || typeof grouped !== 'boolean' ||
      (chunkBytes !== segmentedChunkBytes && chunkBytes !== batchedChunkBytes) ||
      ((recoverOnly || resumable) && chunkBytes !== batchedChunkBytes) || (grouped && !resumable) ||
      (inspectSavedOriginal !== undefined && typeof inspectSavedOriginal !== 'function')) {
    throw new TypeError('Inbound attachment receipt configuration unavailable');
  }
  const selected = Object.freeze({ eventId: selection.eventId, attachmentId: selection.attachmentId });
  const authorization = Object.freeze({ eventId: commandEventId, ...(grouped && { originalEventId: selected.eventId }) });
  const stages = [];
  const recordedStages = [];
  const windowOpen = () => {
    const at = now();
    return Number.isSafeInteger(at) && at > 0 && at < expiresAt;
  };

  async function report(diagnosticStage) {
    stages.push(diagnosticStage);
    if (!windowOpen()) return;
    const value = payload(await call(tools?.[authorize], { ...authorization, diagnosticStage }));
    if (value?.outcome === 'diagnostic_recorded' && value.diagnosticStage === diagnosticStage &&
        Object.keys(value).length === 2) recordedStages.push(diagnosticStage);
  }

  async function blocked(stage) {
    await report(stage);
    return { status: 'blocked', stages, recordedStages };
  }

  if (!windowOpen()) return blocked('window_expired');
  await report('program_started');
  if (!windowOpen()) return blocked('window_expired');
  if (grouped && !recordedStages.includes('program_started')) return blocked('ticket_response_unavailable');
  const batched = chunkBytes === batchedChunkBytes;
  const collect = batched ? collectBatch : collectSegment;
  const requiredTools = [readOriginal, authorize, ...(recoverOnly ? [] : [collect]),
    ...(batched ? [resumable ? readProgress : readReceipt] : [])];
  if (!requiredTools.every(key => typeof tools?.[key] === 'function') || !canUseAttachmentBase64()) {
    return blocked('program_tools_unavailable');
  }

  let failure = 'source_verification_failed';
  let sourceFailure;
  let analysis;
  function rejectSource(offset, stage) {
    if (grouped && (!sourceFailure || offset < sourceFailure.offset)) sourceFailure = { offset, stage };
    return null;
  }
  async function step(tool, args, unavailable, rejected) {
    if (!windowOpen()) {
      failure = 'window_expired';
      return null;
    }
    const response = await call(tools[tool], args);
    if (!windowOpen()) {
      failure = 'window_expired';
      return null;
    }
    const value = payload(response);
    failure = value ? rejected : unavailable;
    return value ? response : null;
  }

  const transfer = createWechatSegmentedOriginal({
    enabled: true,
    target,
    now,
    chunkBytes,
    recoverOnly,
    parallelReads: grouped,
    ...(inspectSavedOriginal && {
      inspectSavedOriginal(bytes, file) {
        try { analysis = inspectSavedOriginal(bytes, file); }
        catch { analysis = { status: 'unavailable', sha256: file.sha256 }; }
      },
    }),
    onStage(stage) {
      if (stage === 'ticket_issued' || stage === 'ticket_renewed' || stage === 'receipt_checking') {
        failure = 'receiver_response_unavailable';
      }
    },
    async readOriginal(args) {
      const response = await step(readOriginal, args, 'source_response_unavailable', 'source_verification_failed');
      if (!windowOpen()) return null;
      if (!payload(response)) return rejectSource(args.offset, 'source_response_unavailable');
      const item = response.content?.[0];
      if (!Array.isArray(response.content) || response.content.length !== 1 || item?.type !== 'resource' ||
          typeof item.resource?.blob !== 'string') {
        failure = 'source_resource_unavailable';
        return rejectSource(args.offset, failure);
      }
      return response;
    },
    async issueTicket() {
      const response = await step(authorize, authorization, 'ticket_response_unavailable', 'ticket_verification_failed');
      const value = payload(response);
      if (value && value.outcome !== 'authorized') failure = 'ticket_response_unavailable';
      return response;
    },
    deliver(args) {
      return step(collect, args, 'receiver_response_unavailable', 'receiver_rejected');
    },
    ...(resumable && {
      readProgress(args) {
        return step(readProgress, args, 'receiver_response_unavailable', 'receiver_response_unavailable');
      },
    }),
    ...(batched && !resumable && {
      readSavedReceipt(args) {
        return step(readReceipt, args, 'receiver_response_unavailable', 'receiver_response_unavailable');
      },
    }),
  });

  const receipt = await transfer(selected, { signal: { get aborted() { return !windowOpen(); } } });
  if (!receipt || !windowOpen()) return blocked(windowOpen() ? sourceFailure?.stage ?? failure : 'window_expired');
  return { status: 'saved', stages, recordedStages, receipt, ...(analysis && { analysis }) };
}

export function runQuotedInboundHandoff({ tools, target, selection, commandEventId, expiresAt,
  batchBytes, resumable, analyzeBeforeHandoff = false, recoverOnly = false, now = Date.now } = {}) {
  if (typeof commandEventId !== 'string' || commandEventId === selection?.eventId || typeof analyzeBeforeHandoff !== 'boolean') {
    throw new TypeError('An exact quote command and its separate attachment event are required');
  }
  if (batchBytes !== batchedChunkBytes || resumable !== true) throw new TypeError('WEI did not confirm resumable signed batches');
  return runWechatInboundStageReceipts({ tools, target, selection, commandEventId, expiresAt,
    chunkBytes: batchBytes, resumable, recoverOnly, now,
    ...(analyzeBeforeHandoff && { inspectSavedOriginal: extractQuotedZipContext }),
  });
}

export async function runPrecedingFilesHandoff({ tools, target, files, commandEventId, expiresAt,
  batchBytes, resumable, recoverOnly = false, now = Date.now } = {}) {
  if (!Array.isArray(files) || !files.length || files.length >= 64 ||
      !isAttachmentEventId(commandEventId) ||
      batchBytes !== batchedChunkBytes || resumable !== true ||
      typeof recoverOnly !== 'boolean') {
    throw new TypeError('A verified preceding-files selection and resumable WEI receiver are required');
  }
  const ids = new Set();
  const attachments = new Set();
  const selected = [];
  for (const file of files) {
    if (!file || !attachmentKinds.includes(file.kind) || !isAttachmentEventId(file.eventId) ||
        file.eventId === commandEventId || !isAttachmentEventId(file.attachmentId) || ids.has(file.eventId) || attachments.has(file.attachmentId)) {
      throw new TypeError('The verified attachment list is invalid');
    }
    ids.add(file.eventId);
    attachments.add(file.attachmentId);
    selected.push({ eventId: file.eventId, attachmentId: file.attachmentId, kind: file.kind });
  }

  const results = new Array(selected.length);
  let next = 0;
  // A finished transfer frees its slot even while the other original is still in flight.
  async function worker() {
    while (next < selected.length) {
      const index = next++;
      const { eventId, attachmentId, kind } = selected[index];
      const result = await runWechatInboundStageReceipts({ tools, target, selection: { eventId, attachmentId },
        commandEventId, expiresAt, chunkBytes: batchBytes, resumable, grouped: true, recoverOnly, now });
      results[index] = { eventId, attachmentId, kind, ...result };
    }
  }
  await Promise.all(Array.from({ length: Math.min(2, selected.length) }, worker));
  return { status: results.every(result => result.status === 'saved') ? 'saved' : 'blocked', files: results };
}

// The caller supplies an event and complete outer text from its verified signed ingress.
export async function runOwnerAttachmentHandoff({
  tools, toolAliases = {}, target, projectLabel, eventId, text, analyzeBeforeHandoff = false,
  recoverOnly = false, now = Date.now, wait = ms => new Promise(resolve => setTimeout(resolve, ms)),
} = {}) {
  const blocked = (phase, details = {}) => ({ status: 'blocked', phase, ...details });
  if (!validTarget(target) || typeof projectLabel !== 'string' || !projectLabel.trim() ||
      !isAttachmentEventId(eventId) || typeof text !== 'string' || !text.trim() ||
      typeof analyzeBeforeHandoff !== 'boolean' || typeof recoverOnly !== 'boolean' ||
      typeof now !== 'function' || typeof wait !== 'function') return blocked('command');

  const required = [recordReceipt, matchAttachment, readOriginal, authorize, receiverStatus, readProgress,
    ...(recoverOnly ? [] : [collectBatch])];
  if (!record(toolAliases) || !canUseAttachmentBase64()) return blocked('tools');
  const selectedTools = Object.fromEntries(required.map(key => [key, tools?.[toolAliases[key] ?? key]]));
  if (Object.values(selectedTools).some(tool => typeof tool !== 'function')) return blocked('tools');
  const route = Object.freeze(Object.fromEntries(targetFields.map(key => [key, target[key]])));
  const fresh = expiresAt => {
    const at = now();
    return Number.isSafeInteger(at) && at > 0 && at < expiresAt;
  };
  let outerDigest;
  try { outerDigest = ownerEventDigest({ eventId, text }); }
  catch { return blocked('command'); }

  const acknowledged = payload(await call(selectedTools[recordReceipt], { eventId }));
  if (acknowledged?.outcome !== 'receipt_recorded' || acknowledged.eventId !== eventId) return blocked('receipt');
  let matched = payload(await call(selectedTools[matchAttachment], { eventId }));
  let deadline = Infinity;
  for (let interval = 1000; matched?.outcome === 'waiting_for_receipts'; interval = Math.min(interval * 2, 8000)) {
    if (!Number.isSafeInteger(matched.expiresAt)) return blocked('waiting_for_receipts');
    deadline = Math.min(deadline, matched.expiresAt);
    if (!fresh(deadline)) return blocked('waiting_for_receipts');
    await wait(Math.min(deadline - now(), interval));
    if (!fresh(deadline)) return blocked('waiting_for_receipts');
    matched = payload(await call(selectedTools[matchAttachment], { eventId }));
  }
  const matchKind = matched?.matchKind;
  if (matched?.outcome !== 'matched' || matched.projectLabel !== projectLabel ||
      !['native_quote', 'preceding_files'].includes(matchKind) ||
      !Number.isSafeInteger(matched.expiresAt)) return blocked('match');
  deadline = Math.min(deadline, matched.expiresAt);
  if (!fresh(deadline)) return blocked('window_expired');

  const quoted = matchKind === 'native_quote';
  const originals = quoted ? [{ eventId: matched.eventId, attachmentId: matched.attachmentId }] : matched.files;
  if (!Array.isArray(originals) || !originals.length || originals.length >= 64 ||
      originals.some(file => !file || !isAttachmentEventId(file.eventId) || file.eventId === eventId ||
        !isAttachmentEventId(file.attachmentId) || (!quoted && !attachmentKinds.includes(file.kind))) ||
      new Set(originals.map(file => file.eventId)).size !== originals.length ||
      new Set(originals.map(file => file.attachmentId)).size !== originals.length) return blocked('selection');

  const receiver = payload(await call(selectedTools[receiverStatus], {}));
  if (receiver?.outcome !== 'ready_for_signed_original' || receiver.mode !== 'seoul_signed_original' ||
      targetFields.some(key => key !== 'pageId' && receiver[key] !== route[key]) ||
      (receiver.pageId !== undefined && receiver.pageId !== route.pageId) ||
      receiver.batchBytes !== batchedChunkBytes || receiver.resumable !== true ||
      (receiver.expiresAt !== undefined && !Number.isSafeInteger(receiver.expiresAt))) return blocked('receiver_ready');
  deadline = Math.min(deadline, receiver.expiresAt ?? deadline);
  if (!fresh(deadline)) return blocked('window_expired');

  async function readHead(file) {
    const args = { eventId: file.eventId, attachmentId: file.attachmentId, offset: 0, expectedSha256: null };
    const response = await call(selectedTools[readOriginal], args);
    const part = inspectAttachmentPart(response, args);
    if (!part || (!quoted && commonAttachmentType(part.info.name)?.kind !== file.kind)) return null;
    return { head: response, metadata: part.info };
  }

  const selected = new Map();
  for (let offset = 0; offset < originals.length; offset += 4) {
    const wave = originals.slice(offset, offset + 4);
    const heads = await Promise.all(wave.map(readHead));
    if (!fresh(deadline)) return blocked('window_expired');
    if (heads.some(head => !head)) return blocked('source_verification_failed');
    for (let index = 0; index < wave.length; index++) selected.set(wave[index].eventId, heads[index]);
  }
  const scopedTools = {
    ...selectedTools,
    [readOriginal](args) {
      const pinned = selected.get(args.eventId);
      if (!pinned || args.attachmentId !== pinned.metadata.attachmentId) return null;
      if (args.offset !== 0) return selectedTools[readOriginal](args);
      const response = pinned.head;
      pinned.head = null;
      return response;
    },
  };
  const settings = { tools: scopedTools, target: route, commandEventId: eventId, expiresAt: deadline,
    batchBytes: batchedChunkBytes, resumable: true, recoverOnly, now };
  const outcome = quoted ? await runQuotedInboundHandoff({ ...settings, selection: originals[0], analyzeBeforeHandoff })
    : await runPrecedingFilesHandoff({ ...settings, files: originals });
  const results = quoted ? [outcome] : outcome.files;
  const savedCount = results.filter(result => result.status === 'saved').length;
  const receipts = results.map(result => result.receipt);
  if (outcome.status !== 'saved' || !fresh(deadline) ||
      new Set(receipts.map(receipt => receipt?.path)).size !== originals.length) {
    return blocked(fresh(deadline) ? 'handoff' : 'window_expired', { savedCount, stages: results.map(result => result.stages) });
  }
  const files = originals.map(({ eventId: originalEventId, attachmentId }, index) =>
    ({ eventId: originalEventId, attachmentId, ...receipts[index] }));
  return { status: 'saved', eventId, matchKind, outerDigest, files, ...(quoted && outcome.analysis && { analysis: outcome.analysis }) };
}

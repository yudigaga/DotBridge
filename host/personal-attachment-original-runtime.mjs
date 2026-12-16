import { createPersonalAttachmentInbox } from './personal-attachment-inbox.mjs';
import { createPersonalAttachmentOriginalReader, isAttachmentLookup } from './personal-attachment-original.mjs';

const unavailable = async () => null;
const isName = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);

function appServerChunkReader({ rpc, server, threadId, environmentId }) {
  if (typeof rpc !== 'function' || !isName(server) || !isName(threadId) ||
      (environmentId !== undefined && !isName(environmentId))) {
    throw new TypeError('Trusted attachment RPC unavailable');
  }
  return (name, args, scope, { signal }) => {
    if (name !== 'read_personal_attachment' || threadId === scope.threadId || signal?.aborted) return null;
    const params = {
      server, tool: name, threadId,
      arguments: args,
      ...(environmentId === undefined ? {} : { environmentId }),
    };
    return rpc('mcpServer/tool/call', params, { signal });
  };
}

export function mountPersonalAttachmentOriginalHost({
  enabled = false, store, readSelection, readCaller, callXiaozhiTool, xiaozhiAppServer,
  acceptOriginal, canReceiveOriginal, now = Date.now,
} = {}) {
  if (enabled === false) return Object.freeze({
    stageOriginal: unavailable, receiveOriginal: unavailable, readReceipt: unavailable,
  });
  if (enabled !== true ||
      (acceptOriginal !== undefined && typeof acceptOriginal !== 'function')) {
    throw new TypeError('Trusted attachment host unavailable');
  }

  let fetchChunk = callXiaozhiTool;
  if (xiaozhiAppServer !== undefined) {
    if (callXiaozhiTool !== undefined || xiaozhiAppServer === null || typeof xiaozhiAppServer !== 'object') {
      throw new TypeError('Trusted attachment RPC unavailable');
    }
    fetchChunk = appServerChunkReader(xiaozhiAppServer);
  }
  if (typeof fetchChunk !== 'function') throw new TypeError('Trusted attachment RPC unavailable');
  const inbox = createPersonalAttachmentInbox({
    store, readSelection, readCaller, acceptOriginal: acceptOriginal ?? unavailable, canReceiveOriginal, now,
  });
  const stage = createPersonalAttachmentOriginalReader({
    readSelection, readCaller, callTool: fetchChunk, deliverOriginal: inbox.deliverOriginal, now,
  });

  return Object.freeze({
    async stageOriginal(input, { signal } = {}) {
      if (!isAttachmentLookup(input) || signal?.aborted) return null;
      const lookup = Object.freeze({ eventId: input.eventId, attachmentId: input.attachmentId });
      const prior = await inbox.readReceipt(lookup);
      if (signal?.aborted) return null;
      if (prior) return prior;
      return await stage(lookup, { signal }) && !signal?.aborted ? inbox.readReceipt(lookup) : null;
    },
    // Without an authenticated native recipient, don't claim the original.
    receiveOriginal: acceptOriginal === undefined ? unavailable : inbox.receiveOriginal,
    readReceipt: inbox.readReceipt,
  });
}

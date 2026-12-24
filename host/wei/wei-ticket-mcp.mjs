import { writeSync } from 'node:fs';
import { eventArtifactBytes, inboundOriginalBytes } from '../../offline/ilink/attachment-limits.mjs';
import { batchedChunkBytes, batchedChunkEncodedChars, handoffTicketPattern,
  segmentedChunkBytes, segmentedChunkEncodedChars, validateSegmentInput } from '../attachment-handoff-format.mjs';
import { createWindowsSegmentedTicketAction } from './wei-segmented-ticket-action.mjs';
import { createWeiFileCheckpoint } from './wei-file-checkpoint.mjs';
import { workspaceThreadLimits } from './wei-workspace-threads.mjs';

const versions = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const versionFormat = /^\d{4}-\d{2}-\d{2}$/u;
const maxFrameBytes = 16 * 1024;
const frameLimit = batchedChunkEncodedChars + maxFrameBytes;
const decoder = new TextDecoder('utf-8', { fatal: true });
const ticketFormat = new RegExp(handoffTicketPattern, 'u');
const ticketSchema = { type: 'string', minLength: 88, maxLength: 4183, pattern: handoffTicketPattern };
const segmentedTool = {
  name: 'collect_private_original_segment',
  description: 'Accept one ordered segment of the single signed original. Call programmatically and keep file bytes in the execution runtime.',
  inputSchema: {
    type: 'object',
    properties: {
      ticket: ticketSchema,
      offset: { type: 'integer', minimum: 0, maximum: eventArtifactBytes - 1, multipleOf: segmentedChunkBytes },
      data: { type: 'string', minLength: 4, maxLength: segmentedChunkEncodedChars },
    },
    required: ['ticket', 'offset', 'data'],
    additionalProperties: false,
  },
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
};
const batchedTool = {
  ...segmentedTool,
  name: 'collect_private_original_batch',
  description: 'Accept up to 1 MiB of the same signed original in order. Call programmatically and keep file bytes in the execution runtime.',
  inputSchema: { ...segmentedTool.inputSchema, properties: {
    ...segmentedTool.inputSchema.properties,
    offset: { ...segmentedTool.inputSchema.properties.offset, multipleOf: batchedChunkBytes },
    data: { ...segmentedTool.inputSchema.properties.data, maxLength: batchedChunkEncodedChars },
  } },
};
const largeBatchedTool = { ...batchedTool, inputSchema: { ...batchedTool.inputSchema, properties: {
  ...batchedTool.inputSchema.properties,
  offset: { ...batchedTool.inputSchema.properties.offset, maximum: inboundOriginalBytes - 1 },
} } };
const savedReceiptTool = {
  name: 'get_wechat_original_handoff_receipt',
  description: 'Read back the original WEI save receipt using its valid Seoul ticket. This operation never writes or receives file bytes.',
  inputSchema: { type: 'object', properties: { ticket: ticketSchema },
    required: ['ticket'], additionalProperties: false },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
};
const progressTool = {
  ...savedReceiptTool,
  name: 'get_wechat_original_handoff_progress',
  description: 'Read the next confirmed batch offset or the saved receipt for the exact original identified by a valid Seoul ticket.',
};
const intakeStatusTool = {
  name: 'get_wechat_original_intake_status',
  description: 'Check whether WEI can receive a Seoul-signed original for the configured project.',
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
};
const inboxStatusTool = { ...intakeStatusTool,
  description: 'Check whether this private WEI inbox can receive a Seoul-signed original.' };
const workspaceThreadsTool = {
  ...intakeStatusTool,
  name: 'list_wechat_workspace_threads',
  description: 'List current Codex thread metadata for exact registered Windows workspace roots on this private WEI host.',
  inputSchema: {
    type: 'object', required: ['workspaceRoots'], additionalProperties: false,
    properties: {
      workspaceRoots: { type: 'array', minItems: 1, maxItems: workspaceThreadLimits.roots,
        items: { type: 'string', minLength: 3, maxLength: workspaceThreadLimits.path, pattern: '^[A-Za-z]:[\\\\/]' } },
      cursor: { type: 'string', minLength: 1, maxLength: workspaceThreadLimits.cursor },
    },
  },
};
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const exact = (value, keys) => record(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const requestId = value => Number.isSafeInteger(value) || (typeof value === 'string' && value.length <= 128);

function reportReceiver(stage, trace, reason) {
  const entry = { component: 'dotbridge.personal_inbound_handoff', source: 'wei', stage, trace, reason };
  try { writeSync(2, JSON.stringify(entry) + '\n'); } catch { /* A closed log stream must not interrupt the signed transfer. */ }
}

// The trusted local launcher verifies the route and pins the issuer before enabling collection.
export async function serveWindowsTicketMcp({
  enabled = false, hostProvider, input = process.stdin, output = process.stdout,
} = {}) {
  const large = enabled === true && hostProvider?.inbox !== undefined;
  const action = large ? createWeiFileCheckpoint({ ...hostProvider, onStage: reportReceiver }) :
    enabled === true ? createWindowsSegmentedTicketAction({ ...hostProvider, enabled: true, onStage: reportReceiver }) : null;
  const readIntakeStatus = action && typeof hostProvider.readIntakeStatus === 'function'
    ? hostProvider.readIntakeStatus : null;
  const listWorkspaceThreads = large && typeof hostProvider.listWorkspaceThreads === 'function'
    ? hostProvider.listWorkspaceThreads : null;
  let offeredVersion;
  let negotiated;
  let initialized = false;
  let active;
  let workspaceRequest;
  const signedRequests = new Map();
  let partial = Buffer.alloc(0);
  let closed = false;

  function emit(frame) {
    if (!closed) output.write(JSON.stringify({ jsonrpc: '2.0', ...frame }) + '\n');
  }
  const result = (id, value) => emit({ id, result: value });
  const error = (id, code, message) => emit({ id, error: { code, message } });
  const denied = (id, text = 'Private original unavailable.') => result(id, { isError: true, content: [{ type: 'text', text }] });

  function close() {
    if (closed) return;
    closed = true;
    active?.controller.abort();
    workspaceRequest?.controller.abort();
    for (const request of signedRequests.values()) request.controller.abort();
    action?.close?.();
  }

  async function queryWorkspace(id, args) {
    const controller = new AbortController();
    workspaceRequest = { id, controller };
    try {
      const page = await listWorkspaceThreads(args, { signal: controller.signal });
      if (controller.signal.aborted) return;
      if (!page) return denied(id, 'Workspace thread metadata unavailable.');
      result(id, { structuredContent: page, content: [{ type: 'text', text: 'Workspace thread metadata listed.' }] });
    } catch {
      if (!controller.signal.aborted) denied(id, 'Workspace thread metadata unavailable.');
    } finally { workspaceRequest = undefined; }
  }

  async function collect(id, args, invoke, resumableRequest) {
    const call = { id, controller: new AbortController() };
    if (resumableRequest) signedRequests.set(id, call);
    else active = call;
    try {
      const saved = await invoke(args, { signal: call.controller.signal });
      if (call.controller.signal.aborted) return;
      if (!saved) return denied(id);
      if (saved.outcome === 'ready') {
        return result(id, { structuredContent: saved,
          content: [{ type: 'text', text: 'Confirmed original upload progress.' }] });
      }
      if (saved.outcome === 'accepted') {
        return result(id, { structuredContent: { outcome: 'accepted', nextOffset: saved.nextOffset },
          content: [{ type: 'text', text: 'Original segment accepted.' }] });
      }
      const { path, name, byteCount, sha256 } = saved;
      result(id, { structuredContent: { outcome: 'saved', path, name, byteCount, sha256 },
        content: [{ type: 'text', text: 'Approved original verified and saved.' }] });
    } catch {
      if (!call.controller.signal.aborted) denied(id);
    } finally {
      if (resumableRequest) signedRequests.delete(id);
      else active = undefined;
    }
  }

  function receive(line) {
    let frame;
    try { frame = JSON.parse(decoder.decode(line)); } catch { return error(null, -32700, 'Parse error'); }
    if (!record(frame) || frame.jsonrpc !== '2.0' || typeof frame.method !== 'string') {
      return error(null, -32600, 'Invalid request');
    }
    const { id, method, params } = frame;
    if (!Object.hasOwn(frame, 'id')) {
      if (method === 'notifications/initialized' && negotiated) initialized = true;
      if (method === 'notifications/cancelled') {
        signedRequests.get(params?.requestId)?.controller.abort();
        if (workspaceRequest?.id === params?.requestId) workspaceRequest?.controller.abort();
        if (active && params?.requestId === active.id) {
          active.controller.abort();
        }
      }
      return;
    }
    if (!requestId(id)) return error(null, -32600, 'Invalid request');
    if (method === 'ping') return result(id, {});
    if (method === 'initialize') {
      if (!record(params) || typeof params.protocolVersion !== 'string' || !versionFormat.test(params.protocolVersion) ||
          !record(params.capabilities) || !record(params.clientInfo) ||
          typeof params.clientInfo.name !== 'string' || !params.clientInfo.name.trim() ||
          typeof params.clientInfo.version !== 'string' || !params.clientInfo.version.trim()) {
        return error(id, -32602, 'Invalid initialization');
      }
      // Discovery and invocation can share one stdio child through the tunnel.
      if (negotiated && params.protocolVersion !== negotiated && params.protocolVersion !== offeredVersion) {
        return error(id, -32602, 'Invalid initialization');
      }
      if (!negotiated) {
        offeredVersion = params.protocolVersion;
        negotiated = versions.includes(offeredVersion) ? offeredVersion : versions[0];
      }
      return result(id, { protocolVersion: negotiated, capabilities: { tools: {} },
        serverInfo: { name: 'dotbridge-wei-ticket-original', version: '1.0.0' } });
    }
    const isBatch = params?.name === batchedTool.name;
    const isReceipt = params?.name === savedReceiptTool.name;
    const isProgress = params?.name === progressTool.name;
    const receiverCall = action && method === 'tools/call' && (params?.name === segmentedTool.name || isBatch);
    if (receiverCall) reportReceiver('receiver_invoked');
    if (!initialized) {
      if (receiverCall) reportReceiver('receiver_rejected', undefined, 'not_initialized');
      return error(id, -32002, 'Server not initialized');
    }
    if (method === 'tools/list') {
      if (params?.cursor !== undefined) return error(id, -32602, 'Invalid cursor');
      return result(id, { tools: action ? [...(readIntakeStatus ? [large ? inboxStatusTool : intakeStatusTool] : []),
        ...(large ? [largeBatchedTool] : [segmentedTool, batchedTool]), savedReceiptTool, progressTool,
        ...(listWorkspaceThreads ? [workspaceThreadsTool] : [])] : [] });
    }
    if (method !== 'tools/call') return error(id, -32601, 'Method not found');
    if (readIntakeStatus && params?.name === intakeStatusTool.name) {
      if (!exact(params.arguments, []) ||
          Object.keys(params).some(key => key !== 'name' && key !== 'arguments' && key !== '_meta')) return denied(id);
      void Promise.resolve().then(readIntakeStatus).then(
        status => status ? result(id, { structuredContent: status,
          content: [{ type: 'text', text: large ? 'This private inbox can receive a Seoul-signed original.' :
            'WEI can receive an original with a valid Seoul signature for the returned project.' }] })
          : denied(id),
        () => denied(id),
      );
      return;
    }
    if (listWorkspaceThreads && params?.name === workspaceThreadsTool.name) {
      if (!record(params.arguments) || Object.keys(params).some(key => key !== 'name' && key !== 'arguments' && key !== '_meta')) {
        return denied(id, 'Workspace thread metadata unavailable.');
      }
      if (workspaceRequest || active?.id === id || signedRequests.has(id)) return error(id, -32000, 'Workspace thread lookup busy');
      void queryWorkspace(id, params.arguments);
      return;
    }
    const invoke = isBatch ? action?.batch : isReceipt ? action?.receipt : isProgress ? action?.progress : large ? null : action;
    const argumentsValid = isBatch ? validateSegmentInput(params.arguments, batchedChunkBytes,
      large ? inboundOriginalBytes : eventArtifactBytes) : (isReceipt || isProgress)
      ? exact(params.arguments, ['ticket']) && typeof params.arguments.ticket === 'string' && ticketFormat.test(params.arguments.ticket)
      : params?.name === segmentedTool.name && validateSegmentInput(params.arguments);
    if (!invoke || !argumentsValid ||
        Object.keys(params).some(key => key !== 'name' && key !== 'arguments' && key !== '_meta')) {
      if (receiverCall) reportReceiver('receiver_rejected', undefined, 'invalid_arguments');
      return denied(id);
    }
    const resumableRequest = isBatch || isReceipt || isProgress;
    if (active?.id === id || signedRequests.has(id) || workspaceRequest?.id === id ||
        (resumableRequest ? signedRequests.size >= 4 : Boolean(active))) {
      if (receiverCall) reportReceiver('receiver_rejected', undefined, 'busy');
      return error(id, -32000, 'Private original action busy');
    }
    void collect(id, params.arguments, invoke, resumableRequest);
  }

  output.on('error', close);
  try {
    for await (const chunk of input) {
      let start = 0;
      while (!closed && start < chunk.length) {
        const endOfLine = chunk.indexOf(10, start);
        const end = endOfLine < 0 ? chunk.length : endOfLine;
        if (partial.length + end - start > frameLimit) {
          error(null, -32600, 'Request exceeds the frame limit');
          return;
        }
        const line = Buffer.concat([partial, chunk.subarray(start, end)]);
        if (endOfLine < 0) {
          partial = line;
          break;
        }
        partial = Buffer.alloc(0);
        receive(line);
        start = end + 1;
      }
      if (closed) return;
    }
  } finally {
    close();
    output.off('error', close);
  }
}

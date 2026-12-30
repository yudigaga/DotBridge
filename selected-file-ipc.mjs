import { createServer, request } from 'node:http';
import { lstat, realpath, chmod, unlink } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { createSelectedFileIngress } from './selected-file-ingress.mjs';
import { createPickedFileHandoff } from './picked-file-handoff.mjs';
import { matchesKeys, isUuid } from './src/http.js';
import { selectedOriginalBytes, selectedSubmitTimeoutMs, selectedSubmitOverheadMs,
  selectedLargeStageThresholdBytes, selectedStageIpcTimeoutMs } from './offline/ilink/attachment-limits.mjs';
import { isNativeMessageId } from './offline/ilink/send-result.js';

const scopeFields = ['eventId', 'fileId', 'versionId', 'bindingKey', 'grantId', 'subscriptionId'];
const contextFields = ['eventId', 'sourceId', 'subscriptionId'];
const permitFields = [...scopeFields, 'byteCount', 'sha256', 'expiresAt'];
const header = 'x-dotbridge-file-scope';
const socketName = 'picked-file-ipc.sock';
const stagePath = '/stage-selected-file';
const discardPath = '/discard-selected-file';
const submitPath = '/submit-selected-file';
const contextPath = '/has-selected-file-context';
const submitOutcomes = new Set(['submitted', 'unknown', 'rejected', 'duplicate', 'native_attachment_unavailable']);
const refused = () => new Error('Selected-file local transport unavailable');
const opaque = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value);
const same = (a, b, fields) => Boolean(a && b && fields.every(field => a[field] === b[field]));
const pick = (obj, fields) => Object.freeze(Object.fromEntries(fields.map(field => [field, obj[field]])));

function selection(value) {
  return matchesKeys(value, scopeFields) && isUuid(value.eventId) && value.eventId.length === 36 &&
    opaque(value.fileId) && opaque(value.grantId) && hex(value.bindingKey) &&
    typeof value.versionId === 'string' && /^sha256-[a-f0-9]{64}$(?![\s\S])/u.test(value.versionId) &&
    typeof value.subscriptionId === 'string' && /^sub_[a-f0-9]{64}$(?![\s\S])/u.test(value.subscriptionId)
    ? pick(value, scopeFields) : null;
}

function contextScope(value) {
  return matchesKeys(value, contextFields) && isUuid(value.eventId) && value.eventId.length === 36 &&
    opaque(value.sourceId) && isNativeMessageId(value.sourceId) &&
    typeof value.subscriptionId === 'string' && /^sub_[a-f0-9]{64}$(?![\s\S])/u.test(value.subscriptionId)
    ? pick(value, contextFields) : null;
}

function parseScope(encoded, validate = selection) {
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]{1,2048}$(?![\s\S])/u.test(encoded)) return null;
  try {
    const bytes = Buffer.from(encoded, 'base64url');
    return bytes.toString('base64url') === encoded ? validate(JSON.parse(bytes.toString('utf8'))) : null;
  } catch { return null; }
}

// The Peer resolves authorization from its own trusted source. The wire never carries a grant decision or a recipient.
export function createPeerFileProtocol({ handoff, readApprovedIntent, submitEventAttachment, hasContext, signal, now = Date.now,
  ready = () => true } = {}) {
  if (![handoff?.stageOriginal, handoff?.discard, readApprovedIntent, now, ready].every(fn => typeof fn === 'function')) throw refused();
  if (submitEventAttachment !== undefined &&
      (typeof submitEventAttachment !== 'function' || typeof handoff.readIntent !== 'function')) throw refused();
  async function authenticate(request) {
    const scope = parseScope(request.headers.get(header));
    if (!scope || !ready() || signal?.aborted) return null;
    const approved = await readApprovedIntent(scope);
    return same(scope, approved, scopeFields) ? pick(approved, permitFields) : null;
  }
  const ingress = createSelectedFileIngress({
    enabled: true, authenticate, now, signal,
    async stillAuthorized(permit) {
      return ready() && !signal?.aborted && same(permit, await readApprovedIntent(pick(permit, scopeFields)), permitFields);
    },
    stageOriginal: handoff.stageOriginal, discardOriginal: handoff.discard,
  });
  function finish(response, status, outcome) {
    response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', connection: 'close' });
    response.end(JSON.stringify({ outcome }));
  }
  return createServer({ maxHeaderSize: 4096, headersTimeout: 5000, requestTimeout: selectedStageIpcTimeoutMs }, async (incoming, outgoing) => {
    try {
      if (!ready() || signal?.aborted || incoming.method !== 'POST') return finish(outgoing, 404, 'not_available');
      const probe = incoming.url === contextPath && typeof hasContext === 'function';
      if (probe || incoming.url === discardPath || (submitEventAttachment && incoming.url === submitPath)) {
        const scope = parseScope(incoming.headers[header], probe ? contextScope : selection);
        if (!scope || incoming.headers['content-length'] !== '0' || incoming.headers['transfer-encoding'] !== undefined) {
          return finish(outgoing, 404, 'not_available');
        }
        if (incoming.url === discardPath) return finish(outgoing, 200, handoff.discard(scope) ? 'discarded' : 'not_staged');
        if (probe) {
          const available = await hasContext(scope) === true && ready() && !signal?.aborted;
          return finish(outgoing, 200, available ? 'available' : 'not_available');
        }

        const controller = new AbortController();
        outgoing.once('close', () => controller.abort());
        const operation = signal ? AbortSignal.any([controller.signal, signal]) : controller.signal;
        const intent = await handoff.readIntent(scope);
        if (operation.aborted || outgoing.destroyed) return;
        if (!ready() || !same(scope, intent, scopeFields) || !Number.isSafeInteger(intent.expiresAt) || intent.expiresAt <= now()) {
          return finish(outgoing, 200, 'rejected');
        }

        let outcome;
        try {
          try {
            outcome = (await submitEventAttachment(scope, { signal: operation }))?.outcome;
          } finally {
            // The API cleans up its checkpoint after recording the submission outcome.
            handoff.discard(scope);
          }
        } catch {
          outcome = 'unknown';
        }
        if (!outgoing.destroyed) finish(outgoing, 200, submitOutcomes.has(outcome) ? outcome : 'unknown');
        return;
      }
      if (incoming.url !== stagePath) return finish(outgoing, 404, 'not_available');
      const controller = new AbortController();
      outgoing.once('close', () => controller.abort());
      const input = new Request('http://localhost' + stagePath, { method: 'POST', headers: incoming.headers,
        body: Readable.toWeb(incoming), duplex: 'half', signal: controller.signal });
      const result = await ingress(input);
      if (!outgoing.destroyed) finish(outgoing, result.status, (await result.json()).outcome);
    } catch {
      if (!outgoing.headersSent && !outgoing.destroyed) finish(outgoing, 404, 'not_available');
      else outgoing.destroy();
    }
  });
}

export function createPeerFileClient({ socketPath, signal } = {}) {
  if (typeof socketPath !== 'string' || !isAbsolute(socketPath)) throw refused();
  async function call(path, scope, bytes, deadline) {
    if (!scope || signal?.aborted) return null;
    const timeoutMs = path === submitPath
      ? deadline === undefined ? 505_000 : Math.min(selectedSubmitTimeoutMs, Math.max(1, deadline - Date.now() + selectedSubmitOverheadMs))
      : path === contextPath ? 5_000 : bytes.length > selectedLargeStageThresholdBytes ? selectedStageIpcTimeoutMs : 30_000;
    const timeout = AbortSignal.timeout(timeoutMs);
    const lifetime = signal ? AbortSignal.any([signal, timeout]) : timeout;
    const encoded = Buffer.from(JSON.stringify(scope)).toString('base64url');
    return new Promise(resolveResult => {
      const req = request({ socketPath, path, method: 'POST', agent: false, signal: lifetime,
        headers: { [header]: encoded, 'content-type': 'application/octet-stream', 'content-length': bytes.length },
      }, incoming => {
        const chunks = [];
        let size = 0;
        incoming.on('data', chunk => {
          size += chunk.length;
          if (size > 256) incoming.destroy(refused());
          else chunks.push(chunk);
        });
        incoming.once('error', () => resolveResult(null));
        incoming.once('end', () => {
          try {
            const result = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            resolveResult(!lifetime.aborted && matchesKeys(result, ['outcome'])
              ? { status: incoming.statusCode, outcome: result.outcome } : null);
          } catch { resolveResult(null); }
        });
      });
      req.once('error', () => resolveResult(null));
      req.end(bytes);
    });
  }
  return Object.freeze({
    async hasContext(input) {
      const result = await call(contextPath, contextScope(input), Buffer.alloc(0)).catch(() => null);
      return result?.status === 200 && result.outcome === 'available';
    },
    async stageOriginal(input, bytes) {
      const scope = selection(input);
      if (!scope || !Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > selectedOriginalBytes) return null;
      const result = await call(stagePath, scope, bytes);
      return result?.status === 202 && result.outcome === 'staged_not_sent' ? scope : null;
    },
    async discardOriginal(input) {
      const result = await call(discardPath, selection(input), Buffer.alloc(0));
      return result?.status === 200 && result.outcome === 'discarded';
    },
    async submit(input, deadline) {
      const scope = selection(input);
      if (!scope || signal?.aborted || deadline !== undefined && (!Number.isSafeInteger(deadline) || deadline <= Date.now())) {
        return { outcome: 'rejected' };
      }
      const result = await call(submitPath, scope, Buffer.alloc(0), deadline).catch(() => null);
      if (result?.status === 404 && result.outcome === 'not_available') return { outcome: 'native_attachment_unavailable' };
      return { outcome: result?.status === 200 && submitOutcomes.has(result.outcome) ? result.outcome : 'unknown' };
    },
  });
}

async function privateDirectory(directory) {
  if (process.platform !== 'linux' || typeof directory !== 'string' || !isAbsolute(directory) ||
      resolve(directory) !== directory || await realpath(directory) !== directory) throw refused();
  const item = await lstat(directory);
  if (!item.isDirectory() || item.uid !== process.getuid() || (item.mode & 0o7777) !== 0o700) throw refused();
  return join(directory, socketName);
}

async function privateSocket(path) {
  const item = await lstat(path);
  if (!item.isSocket() || item.uid !== process.getuid() || (item.mode & 0o7777) !== 0o600) throw refused();
  return item;
}

export function createSeoulSelectedFileApi({ enabled = false, directory, authenticate, stillAuthorized, signal, now } = {}) {
  if (enabled !== true) return createSelectedFileIngress();
  if (typeof authenticate !== 'function' || typeof stillAuthorized !== 'function') throw refused();
  const ingress = createSelectedFileIngress({ enabled, authenticate, stillAuthorized, signal, now,
    async stageOriginal(input, bytes) {
      const socketPath = await privateDirectory(directory);
      await privateSocket(socketPath);
      return createPeerFileClient({ socketPath, signal }).stageOriginal(input, bytes);
    },
    async discardOriginal(input) {
      const socketPath = await privateDirectory(directory);
      await privateSocket(socketPath);
      return createPeerFileClient({ socketPath }).discardOriginal(input);
    },
  });
  return ingress;
}

export function createSeoulSelectedFileContext({ enabled = false, directory, signal } = {}) {
  return async input => {
    if (enabled !== true || signal?.aborted) return false;
    try {
      const socketPath = await privateDirectory(directory);
      await privateSocket(socketPath);
      return await createPeerFileClient({ socketPath, signal }).hasContext(input);
    } catch { return false; }
  };
}

export function createSeoulSelectedFileSubmit({ enabled = false, directory, signal } = {}) {
  return async (input, deadline) => {
    if (enabled !== true) return { outcome: 'native_attachment_unavailable' };
    if (signal?.aborted) return { outcome: 'rejected' };
    let socketPath;
    try {
      socketPath = await privateDirectory(directory);
      await privateSocket(socketPath);
    } catch { return { outcome: 'native_attachment_unavailable' }; }
    return createPeerFileClient({ socketPath, signal }).submit(input, deadline);
  };
}

export async function openSeoulSelectedFilePeer({ enabled = false, directory, readApprovedIntent, submitEventAttachment, hasContext,
  submitOnce, checkpoint, signal, now } = {}) {
  if (enabled !== true) return null;
  if (typeof readApprovedIntent !== 'function' || signal?.aborted ||
      (submitOnce !== undefined && typeof submitOnce !== 'function')) throw refused();
  const path = await privateDirectory(directory);
  try {
    await lstat(path);
    throw refused();
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const handoff = createPickedFileHandoff({ enabled, readApprovedIntent, checkpoint, signal, now });
  let ready = false;
  const server = createPeerFileProtocol({ handoff, readApprovedIntent, submitEventAttachment, hasContext, signal, now, ready: () => ready });
  let bound, closing;
  function close() {
    ready = false;
    handoff.close();
    signal?.removeEventListener('abort', abort);
    closing ??= (async () => {
      const stop = new Promise(done => server.close(done));
      server.closeAllConnections();
      await stop;
      if (!bound) return;
      try {
        const current = await lstat(path);
        if (current.isSocket() && current.uid === process.getuid() &&
            current.ino === bound.ino && current.dev === bound.dev) await unlink(path);
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
    })();
    return closing;
  }
  const abort = () => { void close().catch(() => {}); };
  try {
    await new Promise((readyToSetMode, reject) => {
      server.once('error', reject);
      server.listen({ path }, () => {
        server.removeListener('error', reject);
        server.on('error', abort);
        readyToSetMode();
      });
    });
    bound = await lstat(path);
    if (!bound.isSocket() || bound.uid !== process.getuid()) throw refused();
    await chmod(path, 0o600);
    const checked = await privateSocket(path);
    if (checked.ino !== bound.ino || checked.dev !== bound.dev) throw refused();
    if (signal?.aborted) throw refused();
    ready = true;
    signal?.addEventListener('abort', abort, { once: true });
    return Object.freeze({ xiaozhiReturn: Object.freeze({ readIntent: handoff.readIntent, readOriginal: handoff.readOriginal,
      ...(submitOnce && { submitOnce }) }), close });
  } catch (error) {
    await close();
    throw error;
  }
}

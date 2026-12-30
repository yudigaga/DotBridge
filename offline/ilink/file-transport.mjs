import { AsyncLocalStorage } from 'node:async_hooks';
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomInt } from 'node:crypto';
import { channel } from 'node:diagnostics_channel';
import { setTimeout as sleep } from 'node:timers/promises';

import { isRecord } from '../../src/http.js';
import { isNativeMp4 } from './attachment-content.mjs';
import { eventArtifactBytes, inboundOriginalBytes, inlineAttachmentBytes, largeInboundLifetimeMs,
  selectedOriginalBytes, selectedRetryBudgetMs,
  selectedUploadAttempts, selectedUploadBudgetMs } from './attachment-limits.mjs';
import { createCdnTcpTelemetry } from './cdn-tcp-telemetry.mjs';
import { createOneShotSender } from './once-adapter.js';
import { emitReplyDiagnostic, IlinkSendError } from './reply-diagnostics.js';
import { classifySendResult, isNativeMessageId } from './send-result.js';

export const MAX_NATIVE_FILE_BYTES = inlineAttachmentBytes;
const cdn = 'https://novac2c.cdn.weixin.qq.com/c2c';
const uploadParametersUrl = 'https://ilinkai.weixin.qq.com/ilink/bot/getuploadurl';
const nativeSendOrigin = 'https://ilinkai.weixin.qq.com';
const nativeSendPath = '/ilink/bot/sendmessage';
const queryKey = 'encrypted_query_param';
const jsonLimit = 8192;
const uploadChunkBytes = 64 * 1024;
const hexKey = /^[0-9a-f]{32}$/iu;
const pngHeader = Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex');
const paddedSize = (size) => (Math.floor(size / 16) + 1) * 16;

// A positive video size must match the original or its padded CDN transfer, even on a block boundary.
export function nativeVideoSize(value, limit) {
  if (value === undefined || value === 0 || value === '0') return 0;
  const n = typeof value === 'string' && /^[1-9][0-9]{0,8}(?![\s\S])/u.test(value) ? Number(value) : value;
  // An ftyp box and the moov/trak/mdia/hdlr path alone require at least 60 bytes.
  return Number.isSafeInteger(n) && n >= 60 && (n <= limit || n === paddedSize(limit)) ? n : null;
}

function checkVideoSize(hint, plain, cipher) {
  if (hint && hint !== plain && hint !== cipher) fail('attachment_integrity_failed', 'download_response_length');
}
const md5 = (bytes) => createHash('md5').update(bytes).digest('hex');
const transientUploadStatus = new Set([408, 429, 500, 502, 503, 504]);
const nativePreconnectCodes = new Set(['UND_ERR_CONNECT_TIMEOUT', 'ECONNREFUSED', 'EAI_AGAIN', 'ENETUNREACH', 'EHOSTUNREACH']);
const nativeRateLimitDelayMs = 15_000;

class AttachmentTransportError extends Error {}

const failureDetails = new WeakMap();
const downloadOutcomes = new WeakMap();
const downloadCategories = new Map([
  ['attachment_metadata_invalid', 'download_metadata_invalid'],
  ['attachment_url_rejected', 'download_cdn_locator_rejected'],
  ['attachment_too_large', 'download_size_limit'],
  ['attachment_integrity_failed', 'download_integrity_failed'],
]);
const uploadScope = new AsyncLocalStorage();

function fail(code, detail) {
  const error = new AttachmentTransportError(code);
  if (detail) failureDetails.set(error, detail);
  throw error;
}

export function attachmentDownloadOutcome(error) {
  return downloadOutcomes.get(error) ?? 'download_failed';
}

function opaque(value, max = 4096) {
  return typeof value === 'string' && value.length > 0 && value.length <= max && !/[^\x21-\x7e]/u.test(value);
}

function filename(value) {
  return typeof value === 'string' && value.isWellFormed() && value === value.trim() &&
    Buffer.byteLength(value) <= 255 && value.length > 0 &&
    !/^\.+$/u.test(value) && !/[\\/:\p{C}]/u.test(value);
}

function recognizedImage(bytes) {
  return (bytes.length >= 33 && bytes.subarray(0, pngHeader.length).equals(pngHeader)) ||
    (bytes.length >= 5 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff &&
      bytes.at(-2) === 0xff && bytes.at(-1) === 0xd9);
}

function boundedSignal(signal, milliseconds) {
  const deadline = AbortSignal.timeout(milliseconds);
  return signal ? AbortSignal.any([signal, deadline]) : deadline;
}

function uploadBody(plaintext, key, signal) {
  let offset = 0;
  let complete = false;
  const cipher = createCipheriv('aes-128-ecb', key, null);
  const stream = new ReadableStream({
    pull(controller) {
      signal.throwIfAborted();
      const end = Math.min(plaintext.length, offset + uploadChunkBytes);
      const chunk = cipher.update(plaintext.subarray(offset, end));
      if (chunk.length) controller.enqueue(chunk);
      offset = end;
      if (offset === plaintext.length) {
        controller.enqueue(cipher.final());
        controller.close();
        complete = true;
      }
    },
    cancel() { cipher.destroy(); },
  });
  return { stream, complete: () => complete };
}

function retryAfterMs(value) {
  if (typeof value !== 'string' || value.length > 64) return undefined;
  const trimmed = value.trim();
  if (/^\d+$/u.test(trimmed)) return Number(trimmed) * 1000;
  const deadline = Date.parse(trimmed);
  return Number.isFinite(deadline) ? Math.max(0, deadline - Date.now()) : undefined;
}

function errorCode(error) {
  return error?.cause?.code ?? error?.code;
}

function rateLimited(result) {
  return isRecord(result) && result.ret === -2 && typeof result.errmsg === 'string' &&
    result.errmsg.trim().toLowerCase() === 'rate limited' && !Object.hasOwn(result, 'message_id') &&
    (!Object.hasOwn(result, 'errcode') || result.errcode === -2) &&
    (!Object.hasOwn(result, 'success') || result.success === false);
}

function nativeRetrySender(request, probe) {
  const requestScope = new AsyncLocalStorage();
  const nativeRequests = new Set();
  const hooks = [
    [channel('undici:request:create'), ({ request: native }) => {
      if (requestScope.getStore() === probe && native.method === 'POST' && native.path === nativeSendPath &&
          String(native.origin) === nativeSendOrigin) nativeRequests.add(native);
    }],
    [channel('undici:client:sendHeaders'), ({ request: native }) => {
      if (nativeRequests.has(native)) probe.dispatched = true;
    }],
  ];
  const sendOnce = createOneShotSender({ async request(url, options) {
    try {
      const response = await requestScope.run(probe, () => request(url, options));
      if (!options.signal.aborted && response?.status === 429 && !response.redirected &&
          (!response.url || response.url === url.href)) {
        probe.httpThrottled = true;
        probe.retryAfter = retryAfterMs(response.headers?.get?.('retry-after'));
      }
      return response;
    } catch (error) {
      probe.preconnectFailure = !options.signal.aborted && nativeRequests.size > 0 &&
        !probe.dispatched && nativePreconnectCodes.has(errorCode(error));
      throw error;
    }
  } });
  return async input => {
    for (const [event, handler] of hooks) event.subscribe(handler);
    try { return await sendOnce(input); }
    finally { for (const [event, handler] of hooks) event.unsubscribe(handler); }
  };
}

async function observeUpload(url, diagnostic, operation, largeUploadBytes) {
  if (typeof diagnostic !== 'function') return operation();
  const scope = {};
  const path = url.pathname + url.search;
  let trackedRequest;
  let socket;
  let tcpTelemetry;
  let tcpSummary;
  let offeredBytes = 0;
  let maxPendingBytes = 0;
  let bodyQueued = false;
  const started = performance.now();
  const report = (code, status) => emitReplyDiagnostic(diagnostic, 'attachment_cdn_upload', 'progress', code, status);
  const finishTcp = () => {
    if (tcpTelemetry && !tcpSummary) tcpSummary = tcpTelemetry.finish();
  };
  const subscriptions = [
    [channel('undici:request:create'), ({ request }) => {
      if (uploadScope.getStore() === scope && !trackedRequest && request.method === 'POST' && request.path === path) {
        trackedRequest = request;
      }
    }],
    [channel('undici:client:sendHeaders'), ({ request, socket: currentSocket }) => {
      if (request !== trackedRequest) return;
      socket = currentSocket;
      tcpTelemetry ??= createCdnTcpTelemetry(socket);
      report('upload_socket_ready');
    }],
    [channel('undici:request:bodySent'), ({ request }) => {
      if (request !== trackedRequest) return;
      bodyQueued = true;
      report('upload_body_queued');
    }],
    [channel('undici:request:headers'), ({ request, response }) => {
      if (request !== trackedRequest || response.statusCode < 200) return;
      finishTcp();
      report('upload_response_headers', response.statusCode);
    }],
    [channel('undici:request:error'), ({ request }) => {
      if (request === trackedRequest) finishTcp();
    }],
  ];
  if (largeUploadBytes !== undefined) {
    subscriptions.push([channel('undici:request:bodyChunkSent'), ({ request, chunk }) => {
      if (request !== trackedRequest || !(chunk instanceof Uint8Array)) return;
      offeredBytes = Math.min(largeUploadBytes, offeredBytes + chunk.byteLength);
      maxPendingBytes = Math.max(maxPendingBytes, socket?.writableLength ?? 0);
    }]);
  }
  for (const [source, observe] of subscriptions) source.subscribe(observe);
  try {
    return await uploadScope.run(scope, operation);
  } finally {
    for (const [source, observe] of subscriptions) source.unsubscribe(observe);
    finishTcp();
    void tcpSummary?.then(tcp => {
      if (tcp) emitReplyDiagnostic(diagnostic, 'attachment_cdn_upload', 'progress', 'upload_tcp_summary', undefined, undefined, tcp);
    }).catch(() => {});
    if (largeUploadBytes !== undefined) {
      emitReplyDiagnostic(diagnostic, 'attachment_cdn_upload', 'progress', 'upload_write_summary', undefined, undefined, {
        ciphertextBytes: largeUploadBytes, offeredBytes, maxPendingBytes, bodyQueued,
        elapsedMs: Math.floor(performance.now() - started),
      });
    }
  }
}

function decodeAes(value) {
  if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{22}==|[A-Za-z0-9+/]{43}=)$/u.test(value)) {
    fail('attachment_metadata_invalid', 'download_key_invalid');
  }
  const decoded = Buffer.from(value, 'base64');
  if (decoded.toString('base64') !== value) fail('attachment_metadata_invalid', 'download_key_invalid');
  if (decoded.length === 16) return decoded;
  const text = decoded.toString('utf8');
  if (!hexKey.test(text)) fail('attachment_metadata_invalid', 'download_key_invalid');
  return Buffer.from(text, 'hex');
}

function crypt(create, bytes, key) {
  const cipher = create('aes-128-ecb', key, null);
  return Buffer.concat([cipher.update(bytes), cipher.final()]);
}

function cdnUrl(route, full, query, filekey, { canonicalFileQuery = false, allowOwnerImageQuery = false } = {}) {
  const upload = route === 'upload';
  const prefix = cdn + '/' + route;
  if (upload && typeof full === 'string' && full.length <= 8192) full = full.trim() || undefined;
  if (full === undefined) {
    if (!opaque(query)) {
      const detail = query === undefined ? 'cdn_parameter_missing' : 'cdn_parameter_invalid';
      fail('attachment_metadata_invalid', route + '_' + detail);
    }
    const url = new URL(prefix);
    url.searchParams.set(queryKey, query);
    if (filekey) url.searchParams.set('filekey', filekey);
    return url;
  }
  if (!opaque(full, 8192)) fail('attachment_url_rejected', route + '_cdn_full_url_invalid');
  if (!full.startsWith(prefix + '?')) {
    if (!upload) fail('attachment_url_rejected', 'download_cdn_endpoint_rejected');
    let candidate;
    try { candidate = new URL(full); }
    catch { fail('attachment_url_rejected', 'upload_cdn_full_url_invalid'); }
    if (candidate.origin !== new URL(prefix).origin || candidate.username || candidate.password) {
      fail('attachment_url_rejected', 'upload_cdn_origin_rejected');
    }
    fail('attachment_url_rejected', 'upload_cdn_path_rejected');
  }
  const url = new URL(full);
  const keys = [...url.searchParams.keys()];
  const locatorValues = url.searchParams.getAll(queryKey);
  if (route === 'download') {
    if (full.includes('#')) fail('attachment_url_rejected', 'download_cdn_fragment_rejected');
    if (new Set(keys).size !== keys.length) fail('attachment_url_rejected', 'download_cdn_query_duplicate');
    if (locatorValues.length !== 1) fail('attachment_url_rejected', 'download_cdn_url_parameter_missing');
    const locator = locatorValues[0];
    if (!opaque(locator)) fail('attachment_url_rejected', 'download_cdn_url_parameter_invalid');
    if (query !== undefined && locator !== query) fail('attachment_url_rejected', 'download_cdn_query_conflict');
    if (keys.some(key => key !== queryKey)) {
      // The matching standalone FILE locator is sufficient to construct the fixed CDN request.
      if (canonicalFileQuery && opaque(query)) return cdnUrl('download', undefined, query);
      if (!allowOwnerImageQuery) fail('attachment_url_rejected', 'download_cdn_query_extra');
      if (url.href !== full) fail('attachment_url_rejected', 'download_cdn_full_url_invalid');
    }
    return url;
  }
  const filekeys = url.searchParams.getAll('filekey');
  const taskids = url.searchParams.getAll('taskid');
  if (full.includes('#')) fail('attachment_url_rejected', 'upload_cdn_fragment_rejected');
  if (new Set(keys).size !== keys.length) fail('attachment_url_rejected', 'upload_cdn_query_duplicate');
  if (!locatorValues.length) fail('attachment_url_rejected', 'upload_cdn_parameter_missing');
  if (!opaque(locatorValues[0])) fail('attachment_url_rejected', 'upload_cdn_parameter_invalid');
  if (keys.some(key => ![queryKey, 'filekey', 'taskid'].includes(key))) {
    fail('attachment_url_rejected', 'upload_cdn_query_extra');
  }
  if (filekeys.length && filekeys[0] !== filekey) fail('attachment_url_rejected', 'upload_cdn_filekey_mismatch');
  // Tencent's signed upload URL may include taskid alongside the request's filekey.
  if (taskids.length && !filekeys.length) fail('attachment_url_rejected', 'upload_cdn_taskid_filekey_missing');
  if (taskids.length && !hexKey.test(taskids[0])) fail('attachment_url_rejected', 'upload_cdn_taskid_invalid');
  return url;
}

function reportOwnerImageMetadata(payload, report) {
  if (typeof report !== 'function') return;
  if (!isRecord(payload?.media)) report('image_media_shape_invalid');
  const scheme = payload?.media?.encrypt_type;
  if (scheme !== undefined && typeof scheme !== 'number') report('image_encrypt_type_not_numeric');
  if (typeof scheme === 'number' && scheme !== 0 && scheme !== 1) report('image_encrypt_type_unsupported');
  const hint = payload?.mid_size;
  if (hint === undefined) return;
  if (!Number.isSafeInteger(hint)) report('image_size_hint_not_integer');
  else if (hint < 0 || hint > paddedSize(MAX_NATIVE_FILE_BYTES)) report('image_size_hint_out_of_range');
  else if (hint === 0) report('image_size_hint_zero');
  else if (hint % 16 !== 0) report('image_size_hint_unaligned');
}

function incoming(item, expectedFileBytes, allowMissingImageSize, fileLimit, ownerNativeImage, largeOriginal = false,
  ownerNativeVideo = false) {
  const video = item?.type === 5 && ownerNativeVideo === true;
  if (!isRecord(item) || item.ref_msg != null || item.is_completed === false ||
      (!video && item.type !== 4 && item.type !== 2)) fail('attachment_metadata_invalid');
  const file = item.type === 4;
  const payload = file ? item.file_item : video ? item.video_item : item.image_item;
  if (!isRecord(payload) || !isRecord(payload.media) ||
      (payload.media.encrypt_type !== undefined &&
        payload.media.encrypt_type !== 0 && payload.media.encrypt_type !== 1)) {
    fail('attachment_metadata_invalid');
  }
  let size;
  let cipherSize;
  let videoSize;
  if (file) {
    const declaresSize = Object.hasOwn(payload, 'len');
    const lengthPattern = largeOriginal ? /^[1-9][0-9]{0,8}(?![\s\S])/u : /^[1-9][0-9]{0,7}$/u;
    if (!filename(payload.file_name) ||
        (declaresSize && (typeof payload.len !== 'string' || !lengthPattern.test(payload.len))) ||
        (payload.md5 !== undefined && (typeof payload.md5 !== 'string' || !hexKey.test(payload.md5)))) {
      fail('attachment_metadata_invalid');
    }
    // A caller may know the exact size independently of omitted provider metadata.
    size = declaresSize ? Number(payload.len) : expectedFileBytes;
    if (!Number.isSafeInteger(size) || size < 1) fail('attachment_metadata_invalid');
    if (size > fileLimit) fail('attachment_too_large');
    cipherSize = paddedSize(size);
  } else if (video) {
    videoSize = nativeVideoSize(payload.video_size, fileLimit);
    if (videoSize === null ||
        (payload.video_md5 !== undefined && (typeof payload.video_md5 !== 'string' || !hexKey.test(payload.video_md5)))) {
      fail('attachment_metadata_invalid');
    }
  } else if (ownerNativeImage === true) {
    // The inbound reference's middle-image size does not frame the original CDN response.
    const hint = payload.mid_size;
    if (hint !== undefined && (!Number.isSafeInteger(hint) || hint < 0)) fail('attachment_metadata_invalid');
    if (hint > paddedSize(MAX_NATIVE_FILE_BYTES)) fail('attachment_too_large');
  } else if (Object.hasOwn(payload, 'mid_size') || allowMissingImageSize !== true) {
    cipherSize = payload.mid_size;
    if (!Number.isSafeInteger(cipherSize) || cipherSize < 16 || cipherSize % 16 !== 0) {
      fail('attachment_metadata_invalid');
    }
    if (cipherSize > paddedSize(MAX_NATIVE_FILE_BYTES)) fail('attachment_too_large');
  }
  const { aes_key: aesKey, full_url: fullUrl, encrypt_query_param: query } = payload.media;
  let key;
  if (!file && !video && payload.aeskey !== undefined) {
    if (typeof payload.aeskey !== 'string' || !hexKey.test(payload.aeskey)) {
      fail('attachment_metadata_invalid', 'download_key_invalid');
    }
    key = Buffer.from(payload.aeskey, 'hex');
    if (aesKey !== undefined && !key.equals(decodeAes(aesKey))) {
      fail('attachment_metadata_invalid', 'download_key_invalid');
    }
  } else {
    key = decodeAes(aesKey);
  }
  const downloadUrl = (file || video) && fullUrl === '' ? undefined : fullUrl;
  const downloadQuery = (file || video) && query === '' ? undefined : query;
  return { key, size, cipherSize, videoSize, limit: file || video ? fileLimit : MAX_NATIVE_FILE_BYTES,
    expectedMd5: file ? payload.md5?.toLowerCase() : video ? payload.video_md5?.toLowerCase() : undefined,
    url: cdnUrl('download', downloadUrl, downloadQuery, undefined,
      { canonicalFileQuery: file || video, allowOwnerImageQuery: item.type === 2 && ownerNativeImage === true }) };
}

function discard(response) {
  void response?.body?.cancel().catch(() => {});
}

async function readBoundedBody(response, signal, max, length, consume) {
  const reportedLength = response.headers.get('content-length');
  const encoding = response.headers.get('content-encoding');
  const invalidEncoding = encoding && encoding !== 'identity';
  const invalidLength = reportedLength !== null && (!/^[0-9]+$/u.test(reportedLength) ||
    Number(reportedLength) > max || (length !== undefined && Number(reportedLength) !== length));
  if (invalidEncoding || invalidLength || !response.body) {
    discard(response);
    fail('attachment_response_invalid', invalidEncoding ? 'download_response_encoding'
      : invalidLength ? 'download_response_length' : 'download_response_body');
  }
  const reader = response.body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancel, { once: true });
  let used = 0;
  try {
    signal.throwIfAborted();
    for (;;) {
      const { value, done } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      if (!(value instanceof Uint8Array)) fail('attachment_response_invalid', 'download_response_body');
      if (used + value.byteLength > max) fail('attachment_response_invalid', 'download_response_length');
      await consume(value, used);
      used += value.byteLength;
    }
    if (length !== undefined && used !== length) fail('attachment_integrity_failed', 'download_response_length');
    return used;
  } catch (error) {
    cancel();
    throw error;
  } finally {
    signal.removeEventListener('abort', cancel);
    reader.releaseLock();
  }
}

async function boundedBody(response, signal, max, length) {
  let bytes;
  const used = await readBoundedBody(response, signal, max, length, (value, offset) => {
    bytes ??= Buffer.alloc(max);
    bytes.set(value, offset);
  });
  return bytes?.subarray(0, used) ?? Buffer.alloc(0);
}

function downloadFailure(error, deadline, bounded) {
  const recognized = error instanceof AttachmentTransportError;
  const failure = recognized ? error : new AttachmentTransportError('attachment_download_unavailable');
  let outcome = recognized
    ? failureDetails.get(failure) ?? downloadCategories.get(failure.message) ?? 'download_failed'
    : bounded ? 'download_network_failed' : 'download_failed';
  if (bounded?.aborted) {
    outcome = deadline.aborted && bounded.reason === deadline.reason ? 'download_timeout' : 'download_cancelled';
  }
  downloadOutcomes.set(failure, outcome);
  return failure;
}

export function createIlinkFileTransport({ request, eventArtifacts = false, selectedOriginals = false } = {}) {
  if (typeof request !== 'function') fail('attachment_transport_required');
  const send = createOneShotSender({ request });
  const fileLimit = eventArtifacts === true ? eventArtifactBytes : MAX_NATIVE_FILE_BYTES;
  const outboundFileLimit = selectedOriginals === true ? selectedOriginalBytes : fileLimit;

  async function exactRequest(url, options, rejectedStatus) {
    options.signal.throwIfAborted();
    const response = await request(url, {
      cache: 'no-store', credentials: 'omit', redirect: 'manual', referrerPolicy: 'no-referrer', ...options,
    });
    if (options.signal.aborted || !response || response.redirected ||
        (response.url && response.url !== url.href) || response.status !== 200) {
      rejectedStatus?.(response?.status, response);
      discard(response);
      fail('attachment_provider_rejected', !response ? 'download_response_body'
        : response.redirected || (response.url && response.url !== url.href) ? 'download_response_redirect'
        : 'download_http_status');
    }
    return response;
  }

  async function download(item, { signal, expectedFileBytes, allowMissingImageSize, ownerNativeImage, ownerNativeVideo,
    reportImageMetadata } = {}) {
    let deadline;
    let bounded;
    try {
      if (ownerNativeImage === true && item?.type === 2 && !signal?.aborted) {
        reportOwnerImageMetadata(item.image_item, reportImageMetadata);
      }
      const { url, key, size, cipherSize, videoSize, limit, expectedMd5 } = incoming(item, expectedFileBytes,
        allowMissingImageSize, fileLimit, ownerNativeImage, false, ownerNativeVideo);
      deadline = AbortSignal.timeout(15_000);
      bounded = signal ? AbortSignal.any([signal, deadline]) : deadline;
      const response = await exactRequest(url, { method: 'GET', signal: bounded });
      const ciphertext = await boundedBody(response, bounded, cipherSize ?? paddedSize(Math.min(videoSize || limit, limit)), cipherSize);
      if (ciphertext.length === 0 || ciphertext.length % 16 !== 0) {
        fail('attachment_integrity_failed', 'download_response_length');
      }
      let bytes;
      try {
        bytes = crypt(createDecipheriv, ciphertext, key);
      } catch {
        fail('attachment_integrity_failed', 'download_decrypt_failed');
      }
      checkVideoSize(videoSize, bytes.length, ciphertext.length);
      if (bytes.length === 0 || bytes.length > limit ||
          (size !== undefined && bytes.length !== size) || (expectedMd5 && md5(bytes) !== expectedMd5) ||
          (item.type === 5 && !isNativeMp4(bytes.length, (offset, length) => bytes.subarray(offset, offset + length)))) {
        fail('attachment_integrity_failed');
      }
      return bytes;
    } catch (error) {
      throw downloadFailure(error, deadline, bounded);
    }
  }

  // The caller writes only into a private, unpublished staging file until this resolves.
  async function downloadOriginalFile(item, { signal, expectedFileBytes, ownerNativeVideo = false, write } = {}) {
    let deadline;
    let bounded;
    try {
      const video = item?.type === 5 && ownerNativeVideo === true;
      if ((!video && item?.type !== 4) || typeof write !== 'function' || !Number.isSafeInteger(expectedFileBytes) ||
          expectedFileBytes <= eventArtifactBytes || expectedFileBytes > inboundOriginalBytes) {
        fail('attachment_metadata_invalid');
      }
      const { url, key, size, cipherSize, videoSize, expectedMd5 } = incoming(item, expectedFileBytes, false,
        inboundOriginalBytes, false, true, video);
      if (!video && size !== expectedFileBytes) fail('attachment_integrity_failed');
      deadline = AbortSignal.timeout(Math.min(largeInboundLifetimeMs, 30_000 + Math.ceil(expectedFileBytes / 32)));
      bounded = signal ? AbortSignal.any([signal, deadline]) : deadline;
      const response = await exactRequest(url, { method: 'GET', signal: bounded });
      const decipher = createDecipheriv('aes-128-ecb', key, null);
      const digest = expectedMd5 ? createHash('md5') : null;
      let plainBytes = 0;
      async function store(bytes) {
        try {
          if (plainBytes + bytes.length > expectedFileBytes) fail('attachment_integrity_failed');
          if (!bytes.length) return;
          digest?.update(bytes);
          await write(bytes);
          bounded.throwIfAborted();
          plainBytes += bytes.length;
        } finally { bytes.fill(0); }
      }
      const transferred = await readBoundedBody(response, bounded, paddedSize(expectedFileBytes), cipherSize, async value => {
        for (let offset = 0; offset < value.byteLength; offset += uploadChunkBytes) {
          await store(decipher.update(value.subarray(offset, offset + uploadChunkBytes)));
        }
      });
      let tail;
      try { tail = decipher.final(); }
      catch { fail('attachment_integrity_failed', 'download_decrypt_failed'); }
      await store(tail);
      checkVideoSize(videoSize, plainBytes, transferred);
      if (!plainBytes || (!video && plainBytes !== size) || (digest && digest.digest('hex') !== expectedMd5)) {
        fail('attachment_integrity_failed');
      }
      return plainBytes;
    } catch (error) {
      throw downloadFailure(error, deadline, bounded);
    }
  }

  async function sendMedia({ botToken, contextToken, toUserId, name, bytes, clientId, signal, stillAuthorized, diagnostic } = {}, kind) {
    const image = kind === 'image';
    const video = kind === 'video';
    let stage = 'attachment_parameters';
    const report = (outcome, code, status, providerResponse, progress) =>
      emitReplyDiagnostic(diagnostic, stage, outcome, code, status, providerResponse, progress);
    if (!opaque(botToken) || !opaque(contextToken) || !opaque(toUserId, 256) || !opaque(clientId, 128) ||
        (image ? typeof stillAuthorized !== 'function' : !filename(name)) ||
        (video && (!/\.mp4$/iu.test(name) || typeof stillAuthorized !== 'function')) || !(bytes instanceof Uint8Array) ||
        bytes.byteLength === 0 || bytes.byteLength > (image ? MAX_NATIVE_FILE_BYTES : outboundFileLimit)) {
      report('rejected', 'invalid_input');
      return { outcome: 'rejected' };
    }
    let submittedAttempt = false;
    let unsuccessfulStatus;
    let cdnErrorHeader;
    let readingParameters = false;
    let bounded;
    let failedAttemptReason;
    try {
      const retrySelectedFile = selectedOriginals === true && !image;
      const plaintext = retrySelectedFile && Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
      if ((image && !recognizedImage(plaintext)) ||
          (video && !isNativeMp4(plaintext.length, (offset, length) => plaintext.subarray(offset, offset + length)))) {
        report('rejected', 'invalid_input');
        return { outcome: 'rejected' };
      }
      const largeSelectedFile = retrySelectedFile && plaintext.length > inlineAttachmentBytes;
      const attemptBudget = retrySelectedFile ? selectedUploadBudgetMs(plaintext.length) : 25_000;
      const totalBudget = retrySelectedFile ? selectedRetryBudgetMs(plaintext.length) : attemptBudget;
      const maxAttempts = retrySelectedFile ? selectedUploadAttempts : 1;
      const deadlineAt = performance.now() + totalBudget;
      bounded = boundedSignal(signal, totalBudget);
      const remainingBudget = () => Math.floor(deadlineAt - performance.now());
      const ciphertextLength = paddedSize(plaintext.length);
      const rawDigest = md5(plaintext);
      const usedUploads = new Set();
      const captureStatus = status => { unsuccessfulStatus = status; };
      const permitted = async () => {
        try {
          const allowed = stillAuthorized === undefined ||
            typeof stillAuthorized === 'function' && await stillAuthorized() === true;
          if (!allowed) report('rejected', 'authorization_rejected');
          return allowed;
        } catch {
          report('rejected', 'authorization_unavailable');
          return false;
        }
      };
      let param;
      let aesKey;
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        stage = 'attachment_parameters';
        unsuccessfulStatus = undefined;
        cdnErrorHeader = undefined;
        readingParameters = false;
        failedAttemptReason = undefined;
        bounded.throwIfAborted();
        if (!await permitted()) return { outcome: 'rejected' };
        const timeLeft = remainingBudget();
        if (retrySelectedFile && timeLeft <= 0) throw new DOMException('Upload budget exhausted', 'TimeoutError');
        const cancelAttempt = retrySelectedFile ? new AbortController() : null;
        const attemptDeadline = cancelAttempt ? AbortSignal.timeout(Math.min(attemptBudget, timeLeft)) : null;
        const attemptSignal = cancelAttempt ? AbortSignal.any([bounded, attemptDeadline, cancelAttempt.signal]) : bounded;
        let cdnRequestStarted = false;
        let httpRetry = false;
        let retryAfter;
        let retryDelay;
        let incompleteUpload = false;
        let complete = false;
        const key = randomBytes(16);
        const filekey = randomBytes(16).toString('hex');
        try {
          const params = await exactRequest(new URL(uploadParametersUrl), {
            method: 'POST',
            signal: attemptSignal,
            headers: {
              'Content-Type': 'application/json', AuthorizationType: 'ilink_bot_token',
              Authorization: 'Bearer ' + botToken, 'iLink-App-Id': 'bot', 'iLink-App-ClientVersion': '196608',
              'X-WECHAT-UIN': Buffer.from(String(randomBytes(4).readUInt32BE()), 'ascii').toString('base64'),
            },
            body: JSON.stringify({
              filekey, media_type: image ? 1 : video ? 2 : 3, to_user_id: toUserId, rawsize: plaintext.length,
              rawfilemd5: rawDigest, filesize: ciphertextLength, no_need_thumb: true, aeskey: key.toString('hex'),
              base_info: { channel_version: '3.0.0-beta-1', bot_agent: 'DotBridge/0.2.0-rc.5' },
            }),
          }, captureStatus);
          readingParameters = true;
          const meta = JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(
            await boundedBody(params, attemptSignal, jsonLimit),
          ));
          readingParameters = false;
          if (!isRecord(meta)) fail('attachment_response_invalid');
          if ((meta.ret !== undefined && meta.ret !== 0) ||
              (meta.errcode !== undefined && meta.errcode !== 0)) fail('attachment_provider_rejected');
          report('ready', 'upload_parameters_ready');
          stage = 'attachment_cdn_upload';
          if (!await permitted()) return { outcome: 'rejected' };
          stage = 'attachment_cdn_locator';
          const url = cdnUrl('upload', meta.upload_full_url, meta.upload_param, filekey);
          if (retrySelectedFile) {
            const locator = url.searchParams.get(queryKey);
            if (usedUploads.has(locator)) fail('attachment_url_rejected');
            usedUploads.add(locator);
          }
          report('ready', url.searchParams.has('taskid') ? 'upload_cdn_taskid'
            : meta.upload_full_url?.trim() ? 'upload_cdn_full_url' : 'upload_cdn_parameter_fallback');
          stage = 'attachment_cdn_upload';
          const streamed = largeSelectedFile ? uploadBody(plaintext, key, attemptSignal) : null;
          const body = streamed?.stream ?? crypt(createCipheriv, plaintext, key);
          const upload = await observeUpload(url, diagnostic, () => {
            attemptSignal.throwIfAborted();
            cdnRequestStarted = true;
            return exactRequest(url, {
              method: 'POST', signal: attemptSignal,
              headers: { 'Content-Type': 'application/octet-stream',
                ...(streamed && { 'Content-Length': String(ciphertextLength) }) },
              body, ...(streamed && { duplex: 'half' }),
            }, (status, response) => {
              captureStatus(status);
              if (typeof diagnostic === 'function' && status >= 400) cdnErrorHeader = response.headers?.get?.('x-error-message');
              if (transientUploadStatus.has(status) && !response.redirected && (!response.url || response.url === url.href)) {
                httpRetry = true;
                retryAfter = retryAfterMs(response.headers?.get?.('retry-after'));
              }
            });
          }, largeSelectedFile ? ciphertextLength : undefined);
          param = upload.headers.get('x-encrypted-param');
          discard(upload);
          incompleteUpload = param === null || param === '' || Boolean(streamed && !streamed.complete());
          if (!opaque(param) || (streamed && !streamed.complete())) fail('attachment_response_invalid');
          aesKey = Buffer.from(key.toString('hex'), 'ascii').toString('base64');
          report('ready', 'encrypted_upload_ready');
          complete = true;
        } catch (error) {
          if (attemptSignal.aborted) failedAttemptReason = attemptSignal.reason;
          const attemptTimedOut = attemptDeadline?.aborted && attemptSignal.reason === attemptDeadline.reason;
          const reset = !attemptSignal.aborted && errorCode(error) === 'ECONNRESET';
          if (!cdnRequestStarted || attempt >= maxAttempts || bounded.aborted ||
              !(httpRetry || attemptTimedOut || reset || incompleteUpload)) throw error;
          retryDelay = Math.max(retryAfter ?? 0, 250 * 2 ** (attempt - 1) + randomInt(126));
          if (retryDelay >= remainingBudget()) throw error;
          report('rejected', httpRetry ? 'provider_rejected' : attemptTimedOut ? 'timeout' :
            incompleteUpload ? 'invalid_response' : 'network_error', unsuccessfulStatus, cdnErrorHeader);
        } finally {
          if (!complete) cancelAttempt?.abort();
          key.fill(0);
        }
        if (complete) break;
        if (!await permitted()) return { outcome: 'rejected' };
        report('progress', 'upload_retry_scheduled', unsuccessfulStatus, undefined,
          { nextAttempt: attempt + 1, retryDelayMs: retryDelay });
        await sleep(retryDelay, undefined, { signal: bounded });
      }
      stage = 'attachment_submit';
      if (!await permitted()) return { outcome: 'rejected' };
      bounded.throwIfAborted();
      const media = {
        encrypt_query_param: param,
        aes_key: aesKey, encrypt_type: 1,
      };
      const item = image ? { type: 2, image_item: { media, mid_size: ciphertextLength } }
        : video ? { type: 5, video_item: { media, video_size: ciphertextLength } }
        : { type: 4, file_item: { file_name: name, len: String(plaintext.length), media } };
      const nativeInput = { botToken, signal: bounded, body: { msg: {
          from_user_id: '', to_user_id: toUserId, client_id: clientId, message_type: 2, message_state: 2,
          context_token: contextToken, item_list: [item],
      } } };
      let result;
      for (let attempt = 1; ; attempt++) {
        const probe = {};
        let retryAfter;
        let status;
        let refusal = 'provider_rejected';
        submittedAttempt = true;
        report('started', 'native_request_started');
        try {
          result = await (retrySelectedFile ? nativeRetrySender(request, probe) : send)(nativeInput);
          if (!retrySelectedFile || !rateLimited(result)) break;
          retryAfter = nativeRateLimitDelayMs;
        } catch (error) {
          if (!retrySelectedFile) throw error;
          if (probe.preconnectFailure) {
            retryAfter = 0;
            refusal = 'preconnect_failed';
          } else if (probe.httpThrottled && error instanceof IlinkSendError && error.code === 'http_error' &&
              error.httpStatus === 429) {
            status = 429;
            retryAfter = Math.max(probe.retryAfter ?? 0, nativeRateLimitDelayMs);
          } else throw error;
        }
        // Only a proven non-acceptance can reach this point. The media locator,
        // message body, and client ID are identical for the optional second call.
        const retryDelay = Math.max(retryAfter, 250 + randomInt(126));
        if (attempt >= 2 || bounded.aborted || retryDelay >= remainingBudget()) {
          report('rejected', refusal, status);
          return { outcome: 'rejected' };
        }
        if (!await permitted()) return { outcome: 'rejected' };
        report('progress', 'native_retry_scheduled', status, undefined,
          { nextAttempt: attempt + 1, retryDelayMs: retryDelay });
        try { await sleep(retryDelay, undefined, { signal: bounded }); }
        catch {
          report('rejected', bounded.reason?.name === 'TimeoutError' ? 'timeout' : 'aborted');
          return { outcome: 'rejected' };
        }
        if (!await permitted()) return { outcome: 'rejected' };
      }
      // The REST transport's success alone does not establish attachment submission.
      if (!isRecord(result) || (!Number.isSafeInteger(result.ret) && !isNativeMessageId(result.message_id))) {
        report('unknown', 'invalid_fields');
        return { outcome: 'unknown' };
      }
      if (retrySelectedFile && Number.isSafeInteger(result.ret) && result.ret !== 0 && isNativeMessageId(result.message_id)) {
        report('unknown', 'contradictory_status');
        return { outcome: 'unknown' };
      }
      const { outcome } = classifySendResult(result, null, (id) => id.includes(botToken) || id.includes(contextToken),
        (resolved, code) => report(resolved === 'failed' ? 'rejected' : resolved, code));
      return { outcome: outcome === 'failed' ? 'rejected' : outcome };
    } catch (error) {
      if (submittedAttempt) report('unknown', error instanceof IlinkSendError ? error.code : 'unclassified',
        error instanceof IlinkSendError ? error.httpStatus : undefined);
      else if (stage === 'attachment_cdn_locator') report('rejected', failureDetails.get(error) ?? 'locator_rejected');
      else {
        let code = 'network_error';
        if (bounded?.aborted || failedAttemptReason) code = (bounded?.reason ?? failedAttemptReason)?.name === 'TimeoutError' ? 'timeout' : 'aborted';
        else if (error?.name === 'TimeoutError') code = 'timeout';
        else if (error instanceof AttachmentTransportError) code = error.message === 'attachment_provider_rejected'
          ? 'provider_rejected' : 'invalid_response';
        else if (readingParameters) code = 'invalid_response';
        report('rejected', code, unsuccessfulStatus, cdnErrorHeader);
      }
      return { outcome: submittedAttempt ? 'unknown' : 'rejected' };
    }
  }

  return {
    download,
    downloadOriginalFile,
    sendFile: (delivery) => sendMedia(delivery, 'file'),
    sendImage: (delivery) => sendMedia(delivery, 'image'),
    sendVideo: (delivery) => sendMedia(delivery, 'video'),
  };
}

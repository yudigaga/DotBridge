import { AsyncLocalStorage } from 'node:async_hooks';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { channel } from 'node:diagnostics_channel';

import { isRecord } from '../../src/http.js';
import { eventArtifactBytes, inlineAttachmentBytes, selectedOriginalBytes } from './attachment-limits.mjs';
import { createOneShotSender } from './once-adapter.js';
import { emitReplyDiagnostic, IlinkSendError } from './reply-diagnostics.js';
import { classifySendResult, isNativeMessageId } from './send-result.js';

export const MAX_NATIVE_FILE_BYTES = inlineAttachmentBytes;
const cdn = 'https://novac2c.cdn.weixin.qq.com/c2c';
const uploadParametersUrl = 'https://ilinkai.weixin.qq.com/ilink/bot/getuploadurl';
const queryKey = 'encrypted_query_param';
const jsonLimit = 8192;
const hexKey = /^[0-9a-f]{32}$/iu;
const pngHeader = Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex');
const paddedSize = (size) => (Math.floor(size / 16) + 1) * 16;
const md5 = (bytes) => createHash('md5').update(bytes).digest('hex');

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

async function observeUpload(url, diagnostic, operation) {
  if (typeof diagnostic !== 'function') return operation();
  const scope = {};
  const path = url.pathname + url.search;
  let trackedRequest;
  const report = (code, status) => emitReplyDiagnostic(diagnostic, 'attachment_cdn_upload', 'progress', code, status);
  const subscriptions = [
    [channel('undici:request:create'), ({ request }) => {
      if (uploadScope.getStore() === scope && !trackedRequest && request.method === 'POST' && request.path === path) {
        trackedRequest = request;
      }
    }],
    [channel('undici:client:sendHeaders'), ({ request }) => {
      if (request === trackedRequest) report('upload_socket_ready');
    }],
    [channel('undici:request:bodySent'), ({ request }) => {
      if (request === trackedRequest) report('upload_body_queued');
    }],
    [channel('undici:request:headers'), ({ request, response }) => {
      if (request === trackedRequest && response.statusCode >= 200) report('upload_response_headers', response.statusCode);
    }],
  ];
  for (const [source, observe] of subscriptions) source.subscribe(observe);
  try {
    return await uploadScope.run(scope, operation);
  } finally {
    for (const [source, observe] of subscriptions) source.unsubscribe(observe);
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

function cdnUrl(route, full, query, filekey, { canonicalFileQuery = false } = {}) {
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
      fail('attachment_url_rejected', 'download_cdn_query_extra');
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

function incoming(item, expectedFileBytes, allowMissingImageSize, fileLimit) {
  if (!isRecord(item) || item.ref_msg != null || item.is_completed === false ||
      (item.type !== 4 && item.type !== 2)) fail('attachment_metadata_invalid');
  const file = item.type === 4;
  const payload = file ? item.file_item : item.image_item;
  if (!isRecord(payload) || !isRecord(payload.media) ||
      (payload.media.encrypt_type !== undefined &&
        payload.media.encrypt_type !== 0 && payload.media.encrypt_type !== 1)) {
    fail('attachment_metadata_invalid');
  }
  let size;
  let cipherSize;
  if (file) {
    const declaresSize = Object.hasOwn(payload, 'len');
    if (!filename(payload.file_name) ||
        (declaresSize && (typeof payload.len !== 'string' || !/^[1-9][0-9]{0,7}$/u.test(payload.len))) ||
        (payload.md5 !== undefined && (typeof payload.md5 !== 'string' || !hexKey.test(payload.md5)))) {
      fail('attachment_metadata_invalid');
    }
    // A caller may know the exact size independently of omitted provider metadata.
    size = declaresSize ? Number(payload.len) : expectedFileBytes;
    if (!Number.isSafeInteger(size) || size < 1) fail('attachment_metadata_invalid');
    if (size > fileLimit) fail('attachment_too_large');
    cipherSize = paddedSize(size);
  } else if (Object.hasOwn(payload, 'mid_size') || allowMissingImageSize !== true) {
    cipherSize = payload.mid_size;
    if (!Number.isSafeInteger(cipherSize) || cipherSize < 16 || cipherSize % 16 !== 0) {
      fail('attachment_metadata_invalid');
    }
    if (cipherSize > paddedSize(MAX_NATIVE_FILE_BYTES)) fail('attachment_too_large');
  }
  const { aes_key: aesKey, full_url: fullUrl, encrypt_query_param: query } = payload.media;
  let key;
  if (!file && payload.aeskey !== undefined) {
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
  const downloadUrl = file && fullUrl === '' ? undefined : fullUrl;
  const downloadQuery = file && query === '' ? undefined : query;
  return { key, size, cipherSize, limit: file ? fileLimit : MAX_NATIVE_FILE_BYTES,
    expectedMd5: file ? payload.md5?.toLowerCase() : undefined,
    url: cdnUrl('download', downloadUrl, downloadQuery, undefined, { canonicalFileQuery: file }) };
}

function discard(response) {
  void response?.body?.cancel().catch(() => {});
}

async function boundedBody(response, signal, max, length) {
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
  const bytes = Buffer.alloc(max);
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
      bytes.set(value, used);
      used += value.byteLength;
    }
    if (length !== undefined && used !== length) fail('attachment_integrity_failed', 'download_response_length');
    return bytes.subarray(0, used);
  } catch (error) {
    cancel();
    throw error;
  } finally {
    signal.removeEventListener('abort', cancel);
    reader.releaseLock();
  }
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
      rejectedStatus?.(response?.status);
      discard(response);
      fail('attachment_provider_rejected', !response ? 'download_response_body'
        : response.redirected || (response.url && response.url !== url.href) ? 'download_response_redirect'
        : 'download_http_status');
    }
    return response;
  }

  async function download(item, { signal, expectedFileBytes, allowMissingImageSize } = {}) {
    let deadline;
    let bounded;
    try {
      const { url, key, size, cipherSize, limit, expectedMd5 } = incoming(item, expectedFileBytes, allowMissingImageSize, fileLimit);
      deadline = AbortSignal.timeout(15_000);
      bounded = signal ? AbortSignal.any([signal, deadline]) : deadline;
      const response = await exactRequest(url, { method: 'GET', signal: bounded });
      const ciphertext = await boundedBody(response, bounded, cipherSize ?? paddedSize(limit), cipherSize);
      if (ciphertext.length === 0 || ciphertext.length % 16 !== 0) {
        fail('attachment_integrity_failed', 'download_response_length');
      }
      let bytes;
      try {
        bytes = crypt(createDecipheriv, ciphertext, key);
      } catch {
        fail('attachment_integrity_failed', 'download_decrypt_failed');
      }
      if (bytes.length === 0 || bytes.length > limit ||
          (size !== undefined && bytes.length !== size) || (expectedMd5 && md5(bytes) !== expectedMd5)) {
        fail('attachment_integrity_failed');
      }
      return bytes;
    } catch (error) {
      const recognized = error instanceof AttachmentTransportError;
      const failure = recognized ? error : new AttachmentTransportError('attachment_download_unavailable');
      let outcome = recognized
        ? failureDetails.get(failure) ?? downloadCategories.get(failure.message) ?? 'download_failed'
        : bounded ? 'download_network_failed' : 'download_failed';
      if (bounded?.aborted) {
        outcome = deadline.aborted && bounded.reason === deadline.reason ? 'download_timeout' : 'download_cancelled';
      }
      downloadOutcomes.set(failure, outcome);
      throw failure;
    }
  }

  async function sendMedia({ botToken, contextToken, toUserId, name, bytes, clientId, signal, stillAuthorized, diagnostic } = {}, image) {
    let stage = 'attachment_parameters';
    const report = (outcome, code, status) => emitReplyDiagnostic(diagnostic, stage, outcome, code, status);
    if (!opaque(botToken) || !opaque(contextToken) || !opaque(toUserId, 256) || !opaque(clientId, 128) ||
        (image ? typeof stillAuthorized !== 'function' : !filename(name)) || !(bytes instanceof Uint8Array) ||
        bytes.byteLength === 0 || bytes.byteLength > (image ? MAX_NATIVE_FILE_BYTES : outboundFileLimit)) {
      report('rejected', 'invalid_input');
      return { outcome: 'rejected' };
    }
    let submittedAttempt = false;
    let unsuccessfulStatus;
    let readingParameters = false;
    let bounded;
    try {
      const plaintext = Buffer.from(bytes);
      if (image && !recognizedImage(plaintext)) {
        report('rejected', 'invalid_input');
        return { outcome: 'rejected' };
      }
      bounded = boundedSignal(signal, plaintext.length > eventArtifactBytes ? 90_000 : 25_000);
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
      if (!await permitted()) return { outcome: 'rejected' };
      const key = randomBytes(16);
      const filekey = randomBytes(16).toString('hex');
      const ciphertext = crypt(createCipheriv, plaintext, key);
      const params = await exactRequest(new URL(uploadParametersUrl), {
        method: 'POST',
        signal: bounded,
        headers: {
          'Content-Type': 'application/json', AuthorizationType: 'ilink_bot_token',
          Authorization: 'Bearer ' + botToken, 'iLink-App-Id': 'bot', 'iLink-App-ClientVersion': '196608',
          'X-WECHAT-UIN': Buffer.from(String(randomBytes(4).readUInt32BE()), 'ascii').toString('base64'),
        },
        body: JSON.stringify({
          filekey, media_type: image ? 1 : 3, to_user_id: toUserId, rawsize: plaintext.length,
          rawfilemd5: md5(plaintext), filesize: ciphertext.length, no_need_thumb: true, aeskey: key.toString('hex'),
          base_info: { channel_version: '3.0.0-beta-1', bot_agent: 'DotBridge/0.2.0-rc.5' },
        }),
      }, captureStatus);
      readingParameters = true;
      const meta = JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(
        await boundedBody(params, bounded, jsonLimit),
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
      report('ready', url.searchParams.has('taskid') ? 'upload_cdn_taskid'
        : meta.upload_full_url?.trim() ? 'upload_cdn_full_url' : 'upload_cdn_parameter_fallback');
      stage = 'attachment_cdn_upload';
      const upload = await observeUpload(url, diagnostic, () => exactRequest(url, {
        method: 'POST', signal: bounded, headers: { 'Content-Type': 'application/octet-stream' }, body: ciphertext,
      }, captureStatus));
      const param = upload.headers.get('x-encrypted-param');
      discard(upload);
      if (!opaque(param)) fail('attachment_response_invalid');
      report('ready', 'encrypted_upload_ready');
      stage = 'attachment_submit';
      if (!await permitted()) return { outcome: 'rejected' };
      bounded.throwIfAborted();
      const media = {
        encrypt_query_param: param,
        aes_key: Buffer.from(key.toString('hex'), 'ascii').toString('base64'), encrypt_type: 1,
      };
      const item = image ? { type: 2, image_item: { media, mid_size: ciphertext.length } }
        : { type: 4, file_item: { file_name: name, len: String(plaintext.length), media } };
      submittedAttempt = true;
      report('started', 'native_request_started');
      const result = await send({
        botToken, signal: bounded, body: { msg: {
          from_user_id: '', to_user_id: toUserId, client_id: clientId, message_type: 2, message_state: 2,
          context_token: contextToken, item_list: [item],
        } },
      });
      // The REST transport's success alone does not establish attachment submission.
      if (!isRecord(result) || (!Number.isSafeInteger(result.ret) && !isNativeMessageId(result.message_id))) {
        report('unknown', 'invalid_fields');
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
        if (bounded?.aborted) code = bounded.reason?.name === 'TimeoutError' ? 'timeout' : 'aborted';
        else if (error instanceof AttachmentTransportError) code = error.message === 'attachment_provider_rejected'
          ? 'provider_rejected' : 'invalid_response';
        else if (readingParameters) code = 'invalid_response';
        report('rejected', code, unsuccessfulStatus);
      }
      return { outcome: submittedAttempt ? 'unknown' : 'rejected' };
    }
  }

  return {
    download,
    sendFile: (delivery) => sendMedia(delivery, false),
    sendImage: (delivery) => sendMedia(delivery, true),
  };
}

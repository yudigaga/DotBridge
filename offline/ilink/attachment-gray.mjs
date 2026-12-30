import { createHash, createHmac } from 'node:crypto';
import { constants, closeSync, fstatSync, lstatSync, openSync, readSync, realpathSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';

import { isRecord, isUuid, matchesKeys } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { attachmentChunkBytes, eventArtifactBytes, inboundOriginalBytes, inlineAttachmentBytes } from './attachment-limits.mjs';
import { readTool } from './dot-private-attachments.mjs';
import { attachmentDownloadOutcome, createIlinkFileTransport, nativeVideoSize } from './file-transport.mjs';
import { createPersonalFileBridge, ownerAttachmentBindingKey } from './personal-file-bridge.mjs';
import { commonAttachmentType, commonAttachmentMimeTypes } from './attachment-types.mjs';
import { isAttachmentName, openPrivateFileStore } from './private-file-store.mjs';
import { isNativeMessageId } from './send-result.js';

const windowFields = ['startsAt', 'expiresAt', 'subscriptionId', 'bindingKey'];
const windowOptions = ['directImage', 'documentFiles'];
const sameWindowFields = [...windowFields, ...windowOptions, 'ownerFiles'];
const windowLimitMs = 10 * 60_000;
const markerLimit = 512;
const largeRangeBytes = 1024 * 1024;
const observedOutcomes = new Set(['poll_ok', 'poll_failed', 'unsupported_envelope', 'envelope_time_rejected']);
const diagnosticWindowLimit = 8;
const decoder = new TextDecoder('utf-8', { fatal: true });
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const bindingKeyValid = (value) => typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/u.test(value);
const leaseValid = (value) => typeof value === 'string' && value.length === 68 && /^sub_[a-f0-9]{64}$/u.test(value);
const sameWindow = (a, b) => a && b && sameWindowFields.every((key) => a[key] === b[key]);
const rejected = () => ({ outcome: 'rejected' });
const unavailable = () => ({ isError: true, content: [{ type: 'text', text: 'Private attachment unavailable.' }] });
const fixtures = new Map([
  ['合成像素.png', { byteCount: 70, mimeType: 'image/png', sha256: 'f3e509dbab7c32c505a8649a733b6d8a1c1d555362c3e9ebde7381f2a89cd050' }],
  ['合成单页.pdf', { byteCount: 595, mimeType: 'application/pdf', sha256: 'f5baed0784efef1a3a29fd4942ea3e694c61fbdcdb9284ae516521b3933e7c3b' }],
  ['合成样本.zip', { byteCount: 147, mimeType: 'application/zip', sha256: '3b1cec546cd4858712c39158c53af11f48ff73169cebd6e97f6093cdeb0edfc6' }],
]);
const directImages = new Map([['image.png', 'image/png'], ['image.jpg', 'image/jpeg']]);
const documentMimeTypes = new Map([
  ['.pdf', 'application/pdf'],
  ['.zip', 'application/zip'],
  ['.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
]);


function documentMimeType(name, ownerFiles) {
  if (ownerFiles) return commonAttachmentType(name)?.mimeType;
  const types = documentMimeTypes;
  return isAttachmentName(name) ? types.get(name.slice(name.lastIndexOf('.')).toLowerCase()) : undefined;
}

const ownerMode = (info, mode) => typeof process.geteuid !== 'function' ||
  (info.uid === process.geteuid() && (info.mode & 0o7777) === mode);

function privateDirectory(directory) {
  if (typeof directory !== 'string' || !isAbsolute(directory) || resolve(directory) !== directory) return false;
  const info = lstatSync(directory);
  const actual = realpathSync(directory);
  const samePath = process.platform === 'win32' ? actual.toLowerCase() === directory.toLowerCase() : actual === directory;
  return info.isDirectory() && samePath && ownerMode(info, 0o700);
}

function markerFile(info) {
  return info.isFile() && info.nlink === 1 && info.size > 0 && info.size <= markerLimit && ownerMode(info, 0o600);
}

function unchangedFile(a, b) {
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
}

function readMarker(directory, path, at, ownerFiles) {
  if (!Number.isSafeInteger(at) || at <= 0 || !privateDirectory(directory)) return null;
  const before = lstatSync(path);
  if (!markerFile(before)) return null;
  const file = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const opened = fstatSync(file);
    if (!markerFile(opened) || !unchangedFile(before, opened)) return null;
    const bytes = Buffer.alloc(markerLimit + 1);
    const size = readSync(file, bytes, 0, bytes.length, 0);
    const after = lstatSync(path);
    if (size !== opened.size || !markerFile(after) || !unchangedFile(opened, after)) return null;
    const value = JSON.parse(decoder.decode(bytes.subarray(0, size)));
    if (!isRecord(value) || !Number.isSafeInteger(value.startsAt) || value.startsAt <= 0 || at < value.startsAt ||
        !leaseValid(value.subscriptionId) || !bindingKeyValid(value.bindingKey)) return null;
    if (ownerFiles) {
      return matchesKeys(value, ['startsAt', 'subscriptionId', 'bindingKey'])
        ? { ...value, ownerFiles: true, directImage: true } : null;
    }
    const options = windowOptions.filter((key) => Object.hasOwn(value, key));
    const allowedFields = matchesKeys(value, [...windowFields, ...options]) && options.every((key) => value[key] === true);
    if (!allowedFields || !Number.isSafeInteger(value.expiresAt) || at >= value.expiresAt ||
        value.expiresAt - value.startsAt > windowLimitMs) return null;
    return value;
  } finally { closeSync(file); }
}

function opaqueAttachmentId(bindingKey, sourceId) {
  // Keep the replay key stable across windows without disclosing the provider's ID.
  const hash = createHmac('sha256', Buffer.from(bindingKey, 'hex')).update('dotbridge-gray-attachment\0' + sourceId).digest();
  hash[6] = (hash[6] & 15) | 64;
  hash[8] = (hash[8] & 63) | 128;
  const hex = hash.subarray(0, 16).toString('hex');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}

function windowKey(window) {
  if (window.ownerFiles) return digest(JSON.stringify(['dotbridge-owner-files/v1',
    window.bindingKey, window.startsAt, window.subscriptionId]));
  const identity = ['dotbridge-gray-window', window.bindingKey, window.startsAt, window.expiresAt, window.subscriptionId];
  if (window.directImage === true) identity.push(true);
  if (window.documentFiles === true) identity.push('documentFiles');
  return digest(JSON.stringify(identity));
}

function selectAttachment(message, window, largeInbound) {
  const items = message?.item_list;
  if (!Array.isArray(items) || items.length !== 1) return { failure: 'unsupported_envelope' };
  const capacity = largeInbound && window?.ownerFiles ? inboundOriginalBytes : eventArtifactBytes;
  if (window?.ownerFiles) {
    const item = items[0];
    const payload = item?.type === 2 ? item.image_item : item?.type === 5 ? item.video_item : item?.file_item;
    if (!isRecord(payload) || Object.hasOwn(payload, 'ref_msg') || item.text_item || item.voice_item ||
        item.tool_call_start_item || item.tool_call_result_item ||
        [item.image_item, item.video_item, item.file_item].filter(Boolean).length !== 1) return { failure: 'unsupported_envelope' };
    if (item.type === 5) {
      const size = nativeVideoSize(payload.video_size, capacity);
      if (size === null) return { failure: 'declared_size_mismatch' };
      return { document: { name: 'video.mp4', nativeVideo: true,
        byteCount: Math.min(capacity, size || capacity) } };
    }
  }
  if (items[0]?.type === 2) return { directImage: true };
  if (items[0]?.type !== 4) return { failure: 'unsupported_envelope' };
  const file = items[0].file_item;
  const fixture = !window?.ownerFiles && fixtures.get(file?.file_name);
  if (fixture) return !Object.hasOwn(file, 'len') || file.len === String(fixture.byteCount)
    ? { fixture } : { failure: 'declared_size_mismatch' };
  if (!(window?.ownerFiles || window?.documentFiles) || !documentMimeType(file?.file_name, window.ownerFiles)) {
    return { failure: 'file_name_mismatch' };
  }
  if (typeof file.len !== 'string' || !/^[1-9][0-9]{0,8}(?![\s\S])/u.test(file.len) ||
      Number(file.len) > capacity) return { failure: 'declared_size_mismatch' };
  return { document: { name: file.file_name, byteCount: Number(file.len) } };
}

function sourceId(message) {
  const raw = message?.message_id;
  const id = Number.isSafeInteger(raw) ? String(raw) : raw;
  return typeof id === 'string' && /^[1-9][0-9]{0,19}$(?![\s\S])/u.test(id) &&
    BigInt(id) <= 18446744073709551615n ? id : null;
}

export function openAttachmentGray({ directory, loadBinding, now = Date.now, largeInbound = false } = {}) {
  let store;
  const capacity = largeInbound === true ? inboundOriginalBytes : eventArtifactBytes;
  try {
    if (typeof loadBinding !== 'function' || typeof now !== 'function' || !privateDirectory(directory)) return null;
    store = openPrivateFileStore(directory, { now, eventArtifacts: true });
  } catch { return null; }
  const path = join(directory, 'window.json');
  const ownerPath = join(directory, 'owner-files.json');
  const activeIntake = new Set();
  const diagnosticWindows = new Map();
  let closed = false;

  function marker() {
    if (closed) return null;
    try {
      const owner = lstatSync(ownerPath, { throwIfNoEntry: false });
      if (owner && lstatSync(path, { throwIfNoEntry: false })) return null;
      return readMarker(directory, owner ? ownerPath : path, now(), Boolean(owner));
    } catch { return null; }
  }

  async function snapshot() {
    try {
      const window = marker();
      if (!window) return null;
      const pairing = await loadBinding();
      if (ownerAttachmentBindingKey(pairing) !== window.bindingKey || !sameWindow(window, marker())) return null;
      const binding = ownerPeerBinding({ accountId: pairing.botId, botId: pairing.botId, senderId: pairing.scannerId });
      return binding ? { window, pairing, binding } : null;
    } catch { return null; }
  }

  async function permit(args) {
    if (!isRecord(args?.binding) || !leaseValid(args.subscriptionId) || typeof args.grantId !== 'string' ||
        !/^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(args.grantId)) return null;
    const current = await snapshot();
    if (!current || current.window.subscriptionId !== args.subscriptionId ||
        !Object.keys(current.binding).every((key) => args.binding[key] === current.binding[key])) return null;
    return current.window;
  }

  function staged(window, attachmentId, metadataOnly = false, range) {
    if (!isUuid(attachmentId) || attachmentId.length !== 36 || !sameWindow(window, marker())) return null;
    const selection = { id: attachmentId, direction: 'inbound', bindingKey: windowKey(window), ownerFile: window.ownerFiles === true };
    const spool = window.ownerFiles && largeInbound === true ? store.openOwnerOriginals() : null;
    const onDisk = Boolean(spool?.has(selection));
    const file = onDisk ? spool.read(selection, range?.offset, range?.bytes)
      : metadataOnly ? store.peekMetadata(selection) : store.peek(selection);
    if (!file || !sameWindow(window, marker())) return null;
    if (window.ownerFiles) {
      const mimeType = documentMimeType(file.name, true);
      return mimeType && file.byteCount <= capacity ? { ...file, mimeType, chunkOnly: true, partialRange: onDisk } : null;
    }
    const directImageMime = window.directImage === true && directImages.get(file.name);
    if (directImageMime) return file.byteCount <= inlineAttachmentBytes ? { ...file, mimeType: directImageMime } : null;
    const fixture = fixtures.get(file.name);
    if (fixture) return file.sha256 === fixture.sha256 && file.byteCount === fixture.byteCount
      ? { ...file, mimeType: fixture.mimeType } : null;
    const mimeType = window.documentFiles === true && documentMimeType(file.name);
    return mimeType ? { ...file, mimeType, chunkOnly: true } : null;
  }

  async function readAuthorized(args, range) {
    const window = await permit(args);
    if (!window || typeof args.stillAuthorized !== 'function' || await args.stillAuthorized() !== true ||
        !sameWindow(window, await permit(args))) return null;
    return staged(window, args.attachmentId, false, range);
  }

  function createIntake({ request, publish, emit, pairingKey, classifyAttachment = false } = {}) {
    if (typeof request !== 'function' || typeof publish !== 'function') throw new Error('Private attachment intake unavailable');
    const transport = createIlinkFileTransport({ request, eventArtifacts: true });
    const diagnosticsEnabled = typeof emit === 'function' && bindingKeyValid(pairingKey);

    function report(outcome, expectedWindow) {
      if (!diagnosticsEnabled) return;
      try {
        const live = marker();
        if (!live || live.ownerFiles || live.bindingKey !== pairingKey || (expectedWindow && !sameWindow(live, expectedWindow))) return;
        const at = now();
        for (const [key, entry] of diagnosticWindows) if (entry.expiresAt <= at) diagnosticWindows.delete(key);
        const key = windowKey(live);
        let entry = diagnosticWindows.get(key);
        if (!entry) {
          if (diagnosticWindows.size >= diagnosticWindowLimit) return;
          entry = { expiresAt: live.expiresAt, outcomes: new Set() };
          diagnosticWindows.set(key, entry);
        }
        if (entry.outcomes.has(outcome)) return;
        entry.outcomes.add(outcome);
        void Promise.resolve(emit({ stage: 'attachment_gray', outcome })).catch(() => {});
      } catch { /* Diagnostics do not affect intake. */ }
    }

    function reportForSource(outcome, current, message, context) {
      if (current && current.pairing.pairingId === context?.pairingId && message?.from_user_id === current.binding.senderId &&
          message?.to_user_id === current.binding.botId && (message.group_id === undefined || message.group_id === '') &&
          message.message_type === 1) report(outcome, current.window);
    }

    return {
      observe(outcome) { if (observedOutcomes.has(outcome)) report(outcome); },
      async receive(message, context) {
        const reportIngress = outcome => context?.ingressDiagnostic?.('attachment', outcome);
        const current = await snapshot();
        const { fixture, directImage, document, failure } = selectAttachment(message, current?.window, largeInbound === true);
        const video = message?.item_list?.length === 1 && message.item_list[0]?.type === 5;
        const declared = video ? message.item_list[0].video_item?.video_size : undefined;
        const videoId = message?.message_id === undefined ? 'item' : 'message';
        // A single native video may have only the item's ID. Derivation and staging must use the same ID.
        if (document?.nativeVideo && message.message_id === undefined && isNativeMessageId(message.item_list[0].msg_id)) {
          message = { ...message, message_id: message.item_list[0].msg_id };
        }
        const originalId = sourceId(message);
        const reportVideo = outcome => {
          if (!video || !diagnosticsEnabled || !classifyAttachment || !current?.window.ownerFiles ||
              current.window.bindingKey !== pairingKey || current.pairing.pairingId !== context?.pairingId ||
              message.from_user_id !== current.binding.senderId || message.to_user_id !== current.binding.botId ||
              message.group_id || message.message_type !== 1) return;
          const sizeForm = declared === undefined ? 'absent' : declared === 0 || declared === '0' ? 'zero' :
            typeof declared === 'string' ? 'string' : !Number.isSafeInteger(declared) ? 'other' :
            declared % 16 === 0 ? 'aligned' : 'unaligned';
          try {
            void Promise.resolve(emit({ stage: 'video_intake', outcome, at: now(),
              idSource: originalId ? videoId : 'unavailable', sizeForm })).catch(() => {});
          } catch { /* Reporting is independent of staging. */ }
        };
        if ((!fixture && !directImage && !document) || !originalId || context?.signal?.aborted) {
          reportVideo(failure ?? 'source_rejected');
          if (diagnosticsEnabled) reportForSource(failure ?? 'source_rejected', current, message, context);
          reportIngress(failure ?? 'source_rejected');
          return rejected();
        }
        const occurredAt = message.create_time_ms;
        if (!current || !Number.isSafeInteger(occurredAt) || occurredAt < current.window.startsAt ||
            context?.pairingId !== current.pairing.pairingId) {
          reportForSource('source_rejected', current, message, context);
          reportIngress('source_rejected');
          return rejected();
        }
        const { window } = current;
        async function currentPairing() {
          if (context.signal?.aborted || (window.ownerFiles &&
              await context.readActiveSubscription?.(context.signal) !== window.subscriptionId)) return null;
          const fresh = await snapshot();
          return sameWindow(window, fresh?.window) && !context.signal?.aborted ? fresh.pairing : null;
        }
        const reportSource = outcome => {
          if (outcome !== 'staged') reportVideo(outcome);
          reportForSource(outcome, current, message, context);
          reportIngress(outcome);
        };
        if (directImage && window.directImage !== true) {
          reportSource('image_requires_file');
          return rejected();
        }
        const attachmentId = opaqueAttachmentId(window.bindingKey, originalId);
        if (activeIntake.has(attachmentId)) {
          reportSource('duplicate');
          return { outcome: 'duplicate' };
        }
        activeIntake.add(attachmentId);
        let publishing = false;
        let downloaded = false;
        let stageFailure;
        try {
          const privateRef = { id: attachmentId, bindingKey: windowKey(window), direction: 'inbound' };
          const spool = window.ownerFiles && largeInbound === true ? store.openOwnerOriginals() : null;
          const stageOriginalFile = spool && document?.byteCount > eventArtifactBytes
            ? async (item, { name, signal, stillAuthorized }) => spool.stage(privateRef, {
                name, byteCount: document.byteCount, nativeVideo: document.nativeVideo, stillAuthorized,
                async writeOriginal(write) {
                  reportIngress('download_started');
                  try {
                    const count = await transport.downloadOriginalFile(item, {
                      signal, expectedFileBytes: document.byteCount, ownerNativeVideo: document.nativeVideo, write,
                    });
                    downloaded = true;
                    reportIngress('download_complete');
                    return count;
                  } catch (error) {
                    stageFailure = attachmentDownloadOutcome(error);
                    throw error;
                  }
                },
              })
            : undefined;
          const bridge = createPersonalFileBridge({ now, eventArtifacts: Boolean(document), ownerFiles: window.ownerFiles === true,
            stageOriginalFile,
            transport: {
              async download(item, options) {
                if (directImage && !window.ownerFiles && store.hasDirectImage({ bindingKey: privateRef.bindingKey })) {
                  stageFailure = 'image_slot_used';
                  return null;
                }
                try {
                  const sizePolicy = directImage ? {
                    allowMissingImageSize: true,
                    ...(window.ownerFiles && { ownerNativeImage: true, reportImageMetadata: reportIngress }),
                  } : document?.nativeVideo ? { ownerNativeVideo: true } : { expectedFileBytes: (fixture ?? document).byteCount };
                  reportIngress('download_started');
                  const bytes = await transport.download(item, { ...options, ...sizePolicy });
                  reportIngress('download_complete');
                  downloaded = true;
                  return bytes;
                } catch (error) {
                  stageFailure = attachmentDownloadOutcome(error);
                  throw error;
                }
              },
            },
            loadPairing: currentPairing,
            store: {
              has: () => store.has(privateRef) || Boolean(spool?.has(privateRef)),
              park: ({ name, bytes }) => {
                if (!sameWindow(window, marker()) || context?.signal?.aborted) return null;
                if (directImage) {
                  if (window.ownerFiles ? commonAttachmentType(name)?.kind !== 'image' : !directImages.has(name)) return null;
                  const parked = store.park({ ...privateRef, name, bytes, directImage: !window.ownerFiles, ownerFile: window.ownerFiles === true });
                  if (!parked) stageFailure = 'staging_unavailable';
                  return parked;
                }
                const matches = fixture
                  ? fixtures.get(name) === fixture && bytes.length === fixture.byteCount && digest(bytes) === fixture.sha256
                  : name === document.name && (document.nativeVideo ? bytes.length <= document.byteCount : bytes.length === document.byteCount);
                if (!matches) {
                  stageFailure = 'digest_mismatch';
                  return null;
                }
                const parked = store.park({ ...privateRef, name, bytes, ownerFile: window.ownerFiles === true });
                if (!parked) stageFailure = 'staging_unavailable';
                return parked;
              },
            },
          });
          const received = await bridge.receive(message, context);
          if (received.outcome !== 'staged') {
            const reason = received.outcome === 'duplicate' ? 'duplicate'
              : received.outcome === 'intake_unavailable' ? 'staging_unavailable'
              : downloaded ? 'source_recheck_rejected' : 'source_rejected';
            reportSource(stageFailure ?? reason);
            return received;
          }
          reportSource('staged');
          if (!await currentPairing()) {
            reportSource('source_recheck_rejected');
            return rejected();
          }
          publishing = true;
          const notice = { attachmentId, occurredAt };
          if (classifyAttachment) {
            notice.attachmentKind = commonAttachmentType(received.attachment.name).kind;
          }
          const accepted = await publish(notice, context?.signal) === true;
          reportSource(accepted ? 'publish_accepted' : 'publish_rejected');
          return { outcome: accepted ? 'published' : 'publication_rejected' };
        } catch {
          reportSource(publishing ? 'publish_unknown' : 'staging_unavailable');
          return { outcome: publishing ? 'publication_unknown' : 'intake_unavailable' };
        }
        finally { activeIntake.delete(attachmentId); }
      },
    };
  }

  const read = readTool();
  return {
    directory,
    close() { if (!closed) { closed = true; store.close(); } },
    createIntake,
    async resolveAttachmentReference({ binding, sourceId, subscriptionId } = {}) {
      if (!isRecord(binding) || !isNativeMessageId(sourceId) || !leaseValid(subscriptionId)) return null;
      const current = await snapshot();
      if (!current?.window.ownerFiles || current.window.subscriptionId !== subscriptionId ||
          !matchesKeys(binding, Object.keys(current.binding)) ||
          !Object.keys(current.binding).every((key) => binding[key] === current.binding[key])) return null;
      const attachmentId = opaqueAttachmentId(current.window.bindingKey, sourceId);
      return staged(current.window, attachmentId, true) ? attachmentId : null;
    },
    channel: {
      tools: [{
        ...read,
        inputSchema: {
          ...read.inputSchema,
          properties: {
            ...read.inputSchema.properties,
            offset: { type: 'integer', minimum: 0, maximum: capacity - 1 },
            expectedSha256: { type: ['string', 'null'], pattern: '^[0-9a-f]{64}$' },
          },
        },
        outputSchema: {
          type: 'object', additionalProperties: false,
          required: ['attachmentId', 'name', 'sha256', 'byteCount', 'mimeType'],
          properties: {
            attachmentId: { type: 'string' }, name: { type: 'string' },
            sha256: { type: 'string', pattern: '^[0-9a-f]{64}$' }, byteCount: { type: 'integer' },
            mimeType: { type: 'string', enum: commonAttachmentMimeTypes },
            offset: { type: 'integer', minimum: 0 }, nextOffset: { type: ['integer', 'null'], minimum: 1 },
          },
        },
      }],
      async matchesLease(subscriptionId) { return leaseValid(subscriptionId) && (await snapshot())?.window.subscriptionId === subscriptionId; },
      async canUse(args) { return Boolean(await permit(args)); },
      async verifyInbound(args) {
        try {
          const window = await permit(args);
          return Boolean(window && staged(window, args.attachmentId));
        } catch { return false; }
      },
      async describeInbound(args) {
        try {
          const window = await permit(args);
          if (!window?.ownerFiles || typeof args.stillAuthorized !== 'function' ||
              await args.stillAuthorized() !== true || !sameWindow(window, await permit(args))) return null;
          const file = staged(window, args.attachmentId, true);
          if (!file) return null;
          const { name, sha256, byteCount, expiresAt } = file;
          return { name, sha256, byteCount, expiresAt };
        } catch { return null; }
      },
      async readAttachment(args) {
        try {
          const file = await readAuthorized(args);
          if (!file || file.chunkOnly) return unavailable();
          const { attachmentId } = args;
          const { name, sha256, byteCount, mimeType, bytes } = file;
          return {
            structuredContent: { attachmentId, name, sha256, byteCount, mimeType },
            content: [{ type: 'resource', resource: { uri: 'urn:dotbridge:private-attachment:' + attachmentId,
              mimeType, blob: bytes.toString('base64') } }],
          };
        } catch { return unavailable(); }
      },
      async readAttachmentChunk(args) {
        try {
          const { attachmentId, offset, expectedSha256, rangeBytes = attachmentChunkBytes } = args ?? {};
          if (!Number.isSafeInteger(offset) || offset < 0 ||
              (rangeBytes !== attachmentChunkBytes && (largeInbound !== true || rangeBytes !== largeRangeBytes)) ||
              (expectedSha256 === null ? offset !== 0 : typeof expectedSha256 !== 'string')) return unavailable();
          const file = await readAuthorized(args, { offset, bytes: rangeBytes });
          if (!file || offset >= file.byteCount || (expectedSha256 !== null && expectedSha256 !== file.sha256)) return unavailable();
          const { name, sha256, byteCount, mimeType, bytes } = file;
          const end = Math.min(offset + rangeBytes, byteCount);
          const chunk = file.partialRange ? bytes : bytes.subarray(offset, end);
          return {
            structuredContent: { attachmentId, name, sha256, byteCount, mimeType, offset, nextOffset: end === byteCount ? null : end },
            content: [{ type: 'resource', resource: { uri: 'urn:dotbridge:private-attachment:' + attachmentId + '#' + offset,
              mimeType: 'application/octet-stream', blob: chunk.toString('base64') } }],
          };
        } catch { return unavailable(); }
      },
      async sendAttachment() { return unavailable(); },
    },
  };
}

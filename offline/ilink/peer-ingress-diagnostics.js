const intervalMs = 30_000;
const maxLifetimeMs = 10 * 60_000;
const maxPerOutcome = 4;

const outcomes = new Map(Object.entries({
  probe: ['ready'],
  poll: ['started', 'empty', 'completed', 'timed_out', 'cancelled', 'input_invalid', 'transport_failed',
    'transport_rejected', 'body_too_large', 'json_invalid', 'response_invalid', 'batch_invalid', 'account_cooldown'],
  shape: ['text', 'voice', 'image', 'image_without_media', 'file', 'file_without_media',
    'video', 'video_without_media', 'multiple_items', 'unknown_item', 'invalid_items'],
  owner: ['route_rejected', 'envelope_time_rejected'],
  text: ['accepted', 'source_rejected', 'context_unavailable', 'pairing_message', 'duplicate', 'project_rejected',
    'intake_unavailable', 'intake_rejected'],
  attachment: ['source_rejected', 'unsupported_envelope', 'declared_size_mismatch', 'file_name_mismatch',
    'image_requires_file', 'image_slot_used', 'digest_mismatch', 'duplicate', 'download_started', 'download_complete',
    'download_failed', 'download_metadata_invalid', 'download_key_invalid', 'download_cdn_locator_rejected',
    'download_cdn_endpoint_rejected', 'download_cdn_fragment_rejected', 'download_cdn_query_conflict',
    'download_cdn_query_duplicate', 'download_cdn_query_extra', 'download_cdn_url_parameter_invalid',
    'download_cdn_url_parameter_missing', 'download_size_limit', 'download_integrity_failed', 'download_decrypt_failed',
    'download_response_body', 'download_response_encoding', 'download_response_length', 'download_response_redirect',
    'download_cdn_parameter_missing', 'download_cdn_parameter_invalid', 'download_cdn_full_url_invalid',
    'image_media_shape_invalid', 'image_encrypt_type_not_numeric', 'image_encrypt_type_unsupported',
    'image_size_hint_not_integer', 'image_size_hint_out_of_range', 'image_size_hint_zero', 'image_size_hint_unaligned',
    'download_http_status', 'download_network_failed', 'download_timeout', 'download_cancelled', 'source_recheck_rejected',
    'staging_unavailable', 'staged', 'publish_accepted', 'publish_rejected', 'publish_unknown', 'intake_unavailable'],
}).map(([phase, values]) => [phase, new Set(values)]));

export function ownerIngressShape(items) {
  if (!Array.isArray(items) || !items.length) return 'invalid_items';
  if (items.length > 1) return 'multiple_items';
  const item = items[0];
  if (item?.type === 1) return 'text';
  if (item?.type === 2) return item.image_item?.media ? 'image' : 'image_without_media';
  if (item?.type === 3) return 'voice';
  if (item?.type === 4) return item.file_item?.media ? 'file' : 'file_without_media';
  if (item?.type === 5) return item.video_item?.media ? 'video' : 'video_without_media';
  return 'unknown_item';
}

function emitDiagnostic(emit, phase, outcome, count) {
  try { emit({ stage: 'owner_ingress_diagnostic', phase, outcome, count }); }
  catch { /* Diagnostics do not affect the active Peer. */ }
}

function mediaBudgetDiagnostic(mediaEvents, emit) {
  if (typeof mediaEvents !== 'string' || !/^[1-4]$/u.test(mediaEvents) || typeof emit !== 'function') return undefined;
  let remaining = Number(mediaEvents);
  const pollCounts = new Map();
  const mediaCounts = new Map();
  let ready = false;
  const report = (phase, outcome) => {
    if (phase === 'probe' && outcome === 'ready' && !ready) {
      ready = true;
      emitDiagnostic(emit, phase, outcome, 1);
    }
    if (phase !== 'poll' || remaining === 0 || !outcomes.get('poll').has(outcome)) return;
    const count = (pollCounts.get(outcome) ?? 0) + 1;
    if (count > 2) return;
    pollCounts.set(outcome, count);
    emitDiagnostic(emit, phase, outcome, count);
  };
  report.beginMedia = shape => {
    if (!remaining || shape === 'text' || shape === 'voice' || !outcomes.get('shape').has(shape)) return undefined;
    remaining--;
    const observed = new Set();
    return (phase, outcome) => {
      if ((phase !== 'shape' && phase !== 'owner' && phase !== 'attachment') ||
          !outcomes.get(phase).has(outcome) || observed.size >= 12) return;
      const key = phase + '/' + outcome;
      if (observed.has(key)) return;
      observed.add(key);
      const count = (mediaCounts.get(key) ?? 0) + 1;
      mediaCounts.set(key, count);
      emitDiagnostic(emit, phase, outcome, count);
    };
  };
  return report;
}

export function createOwnerIngressDiagnostic({ until, mediaEvents, emit, now = Date.now }) {
  if (mediaEvents !== undefined) return until === undefined ? mediaBudgetDiagnostic(mediaEvents, emit) : undefined;
  if (typeof until !== 'string' || !/^[1-9][0-9]{0,15}$/u.test(until) || typeof emit !== 'function') return undefined;
  const start = now();
  const end = Number(until);
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end <= start || end - start > maxLifetimeMs) return undefined;
  const counts = new Map();
  let bucket = 0;
  const report = (phase, outcome) => {
    const at = now();
    if (!Number.isSafeInteger(at) || at < start || at >= end || !outcomes.get(phase)?.has(outcome)) return;
    const nextBucket = Math.floor((at - start) / intervalMs);
    if (nextBucket < bucket) return;
    if (nextBucket > bucket) {
      counts.clear();
      bucket = nextBucket;
    }
    const key = phase + '/' + outcome;
    const count = (counts.get(key) ?? 0) + 1;
    if (count > maxPerOutcome) return;
    counts.set(key, count);
    emitDiagnostic(emit, phase, outcome, count);
  };
  return report;
}

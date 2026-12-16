import { isRecord } from '../../src/http.js';

const transportCodes = new Set([
  'timeout', 'network_error', 'aborted', 'http_error', 'redirect_rejected', 'invalid_response', 'invalid_input', 'unclassified',
]);

const diagnosticCodes = {
  attachment_peer: {
    ready: new Set(['owner_context_checked', 'original_claimed', 'transport_ready']),
    rejected: new Set(['owner_context_rejected', 'authorization_rejected', 'claim_mismatch', 'peer_rejected']),
  },
  attachment_parameters: {
    ready: new Set(['upload_parameters_ready']),
    rejected: new Set(['invalid_input', 'authorization_rejected', 'authorization_unavailable', 'provider_rejected',
      'invalid_response', 'timeout', 'aborted', 'network_error']),
  },
  attachment_cdn_locator: {
    ready: new Set(['upload_cdn_taskid', 'upload_cdn_full_url', 'upload_cdn_parameter_fallback']),
    rejected: new Set(['locator_rejected', 'upload_cdn_full_url_invalid', 'upload_cdn_origin_rejected',
      'upload_cdn_path_rejected', 'upload_cdn_fragment_rejected', 'upload_cdn_query_duplicate',
      'upload_cdn_parameter_missing', 'upload_cdn_parameter_invalid', 'upload_cdn_query_extra',
      'upload_cdn_filekey_mismatch', 'upload_cdn_taskid_filekey_missing', 'upload_cdn_taskid_invalid']),
  },
  attachment_cdn_upload: {
    progress: new Set(['upload_socket_ready', 'upload_body_queued', 'upload_response_headers']),
    ready: new Set(['encrypted_upload_ready']),
    rejected: new Set(['authorization_rejected', 'authorization_unavailable', 'provider_rejected',
      'invalid_response', 'timeout', 'aborted', 'network_error']),
  },
  attachment_submit: {
    started: new Set(['native_request_started']),
    submitted: new Set(['provider_accepted', 'provider_status_absent']),
    rejected: new Set(['authorization_rejected', 'authorization_unavailable', 'provider_rejected', 'aborted', 'timeout']),
    unknown: new Set(['invalid_fields', 'contradictory_status', ...transportCodes]),
  },
  reply_transport: { unknown: transportCodes },
  reply_provider: {
    unknown: new Set(['invalid_fields', 'contradictory_status']),
    submitted: new Set(['provider_accepted', 'provider_status_absent']),
    failed: new Set(['provider_rejected']),
  },
  reply_report: {
    acknowledged: new Set(['worker_acknowledged', 'worker_isolation_confirmed', 'worker_circuit_open']),
    unconfirmed: new Set(['worker_http_error', 'worker_invalid_response', 'worker_unreachable', 'worker_session_unready']),
  },
};

const validHttpStatus = (value) => Number.isInteger(value) && value >= 100 && value <= 599;

function responseFieldType(response, name) {
  const field = Object.getOwnPropertyDescriptor(response, name);
  if (!field) return 'absent';
  const value = field.value;
  if (value === null) return 'null';
  const type = typeof value;
  if (type === 'number') return Number.isSafeInteger(value) ? 'safe_integer' : 'invalid_number';
  if (Array.isArray(value)) return 'array';
  return type === 'boolean' || type === 'string' || type === 'object' ? type : 'other';
}

function providerResponseShape(response) {
  if (!isRecord(response)) return 'non_object';
  const shape = {
    ret: responseFieldType(response, 'ret'),
    success: responseFieldType(response, 'success'),
    errcode: responseFieldType(response, 'errcode'),
  };
  if (Object.values(shape).every((type) => type === 'absent')) {
    return { ...shape, errmsg: responseFieldType(response, 'errmsg'), message_id: responseFieldType(response, 'message_id'),
      otherFieldCount: Math.min(8, Object.keys(response).filter((name) => name !== 'errmsg' && name !== 'message_id').length) };
  }
  return shape;
}

export class IlinkSendError extends Error {
  constructor(code, httpStatus) {
    super('send_unknown');
    this.code = transportCodes.has(code) ? code : 'unclassified';
    if (validHttpStatus(httpStatus)) this.httpStatus = httpStatus;
  }
}

export function emitReplyDiagnostic(log, stage, outcome, code, httpStatus, providerResponse) {
  if (!Object.hasOwn(diagnosticCodes, stage)) return;
  const outcomes = diagnosticCodes[stage];
  if (!Object.hasOwn(outcomes, outcome) || !outcomes[outcome].has(code)) return;
  const status = validHttpStatus(httpStatus) ? { httpStatus } : {};
  try {
    const shape = stage === 'reply_provider' && code === 'invalid_fields'
      ? { responseShape: providerResponseShape(providerResponse) } : {};
    log?.({ stage, outcome, code, ...status, ...shape });
  } catch { /* Diagnostics never change delivery. */ }
}

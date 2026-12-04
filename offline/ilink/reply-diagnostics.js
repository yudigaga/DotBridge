import { isRecord } from '../../src/http.js';

const transportCodes = new Set([
  'timeout', 'network_error', 'aborted', 'http_error', 'redirect_rejected', 'invalid_response', 'invalid_input', 'unclassified',
]);

const diagnosticCodes = {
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

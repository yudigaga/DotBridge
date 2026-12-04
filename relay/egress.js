import { Resolver } from 'node:dns/promises';
import { Agent, request as httpsRequest } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { checkServerIdentity } from 'node:tls';
import { trustedCallbackOrigin, trustedCallbackTarget } from '../src/callback-origin.js';

const MAX_REQUEST_BYTES = 16 * 1024;
const MAX_CHALLENGE_BYTES = 2 * 1024;
const DEFAULT_TIMEOUT_MS = 3_000;
const certificateErrorCodes = new Set([
  'CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'CERT_REJECTED', 'CERT_REVOKED', 'CERT_UNTRUSTED',
  'CERT_SIGNATURE_FAILURE', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'HOSTNAME_MISMATCH', 'INVALID_CA',
  'INVALID_PURPOSE', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
]);

const blockedNetworks = new BlockList();
for (const [network, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) blockedNetworks.addSubnet(network, prefix, 'ipv4');

for (const [network, prefix] of [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20],
]) blockedNetworks.addSubnet(network, prefix, 'ipv6');

const globalIPv6 = new BlockList();
globalIPv6.addSubnet('2000::', 3, 'ipv6');

const signedHeaders = new Map([
  ['content-type', /^application\/json$/],
  ['webhook-id', /^[A-Za-z0-9_-]{1,160}$/],
  ['webhook-timestamp', /^\d{1,12}$/],
  ['webhook-signature', /^v1,[A-Za-z0-9+/]{43}=(?: v1,[A-Za-z0-9+/]{43}=)?$/],
  ['x-mcp-subscription-id', /^[A-Za-z0-9_-]{1,160}$/],
]);

export class CallbackTransportError extends Error {
  constructor(code, status) {
    super(code);
    this.name = 'CallbackTransportError';
    this.code = code;
    if (status !== undefined) this.status = status;
  }
}

function transportFailure(error, signal, status) {
  if (error instanceof CallbackTransportError) return error;
  const code = error?.code;
  if (signal.aborted || code === 'ETIMEDOUT' || code === 'ERR_TLS_HANDSHAKE_TIMEOUT') {
    return new CallbackTransportError('timeout', status);
  }
  if (certificateErrorCodes.has(code) || (typeof code === 'string' && /^ERR_(TLS|SSL)_/.test(code))) {
    return new CallbackTransportError('tls_failed', status);
  }
  return new CallbackTransportError('network_failed', status);
}

function normalizeAddress(value) {
  if (typeof value !== 'string' || value.includes('%')) return null;
  const family = isIP(value);
  if (family === 4) return { family, address: value };
  if (family !== 6) return null;

  const address = new URL(`http://[${value}]/`).hostname.slice(1, -1);
  const mapped = /^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/.exec(address);
  if (!mapped) return { family, address };

  const first = Number.parseInt(mapped[1], 16);
  const second = Number.parseInt(mapped[2], 16);
  return { family: 4, address: [first >> 8, first & 255, second >> 8, second & 255].join('.') };
}

function publicAddress(value) {
  const record = normalizeAddress(value);
  if (!record) return null;
  if (record.family === 6 && !globalIPv6.check(record.address, 'ipv6')) return null;
  return blockedNetworks.check(record.address, `ipv${record.family}`) ? null : record;
}

async function resolveFamily(lookup, hostname) {
  try {
    return await lookup(hostname);
  } catch (error) {
    if (error?.code === 'ENODATA') return [];
    throw new CallbackTransportError('dns_failed');
  }
}

async function resolveDestination(hostname, signal, createResolver) {
  if (signal.aborted) throw new CallbackTransportError('timeout');
  const resolver = createResolver();
  const abort = Promise.withResolvers();
  const onAbort = () => abort.reject(new CallbackTransportError('timeout'));
  signal.addEventListener('abort', onAbort, { once: true });
  try {
    const absoluteName = `${hostname}.`;
    const answers = await Promise.race([
      Promise.all([
        resolveFamily(resolver.resolve4.bind(resolver), absoluteName),
        resolveFamily(resolver.resolve6.bind(resolver), absoluteName),
      ]),
      abort.promise,
    ]);
    if (!answers.every(Array.isArray)) throw new CallbackTransportError('dns_failed');
    const records = answers.flat().map(publicAddress);
    if (records.length === 0) throw new CallbackTransportError('dns_failed');
    if (records.some((record) => !record)) throw new CallbackTransportError('destination_blocked');
    return records[0];
  } finally {
    signal.removeEventListener('abort', onAbort);
    resolver.cancel();
  }
}

function buildHeaders(source, body) {
  if (!source || typeof source !== 'object' || Array.isArray(source)) throw new CallbackTransportError('invalid_request');
  const headers = Object.create(null);
  for (const [name, value] of Object.entries(source)) {
    const nameLower = name.toLowerCase();
    const pattern = signedHeaders.get(nameLower);
    if (!pattern || typeof value !== 'string' || !pattern.test(value) || Object.hasOwn(headers, nameLower)) {
      throw new CallbackTransportError('invalid_request');
    }
    headers[nameLower] = value;
  }
  if (Object.keys(headers).length !== signedHeaders.size) throw new CallbackTransportError('invalid_request');
  headers['content-length'] = body.length;
  headers['accept-encoding'] = 'identity';
  return headers;
}

async function readResponse(response, kind, signal) {
  const status = response.statusCode;
  if (!Number.isInteger(status) || status < 200 || status > 599) {
    response.destroy();
    throw new CallbackTransportError('invalid_response');
  }

  // A redirect is the terminal result of this connection. Location is never used.
  if (kind === 'event' || status >= 300) {
    response.destroy();
    return { status };
  }

  const encoding = response.headers['content-encoding'];
  if (encoding && encoding.toLowerCase() !== 'identity') {
    response.destroy();
    throw new CallbackTransportError('invalid_response', status);
  }

  const chunks = [];
  let received = 0;
  try {
    for await (const chunk of response) {
      received += chunk.length;
      if (received > MAX_CHALLENGE_BYTES) throw new CallbackTransportError('response_too_large', status);
      chunks.push(chunk);
    }
  } catch (error) {
    throw transportFailure(error, signal, status);
  }

  try {
    return { status, body: new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)) };
  } catch {
    throw new CallbackTransportError('invalid_response', status);
  }
}

async function sendPinned({ target, destination, headers, body, job, signal, beforeWrite }, request) {
  const agent = new Agent({ keepAlive: false, maxCachedSessions: 0 });
  try {
    return await new Promise((resolve, reject) => {
      if (signal.aborted) {
        reject(new CallbackTransportError('timeout'));
        return;
      }

      const req = request({
        agent,
        method: 'POST',
        hostname: target.hostname,
        path: `${target.pathname}${target.search}`,
        port: 443,
        servername: target.hostname,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        checkServerIdentity: (_hostname, cert) => checkServerIdentity(target.hostname, cert),
        family: destination.family,
        autoSelectFamily: false,
        lookup(name, options, callback) {
          if (name !== target.hostname || options.all) {
            callback(new CallbackTransportError('destination_blocked'));
            return;
          }
          callback(null, destination.address, destination.family);
        },
        headers,
        signal,
      }, (response) => readResponse(response, job.kind, signal).then(resolve, reject));

      req.once('error', reject);
      req.once('socket', (socket) => {
        socket.once('secureConnect', () => {
          const peer = normalizeAddress(socket.remoteAddress);
          if (!socket.authorized) {
            req.destroy(new CallbackTransportError('tls_failed'));
          } else if (!peer || peer.address !== destination.address || peer.family !== destination.family) {
            req.destroy(new CallbackTransportError('destination_blocked'));
          } else if (signal.aborted) {
            req.destroy(new CallbackTransportError('timeout'));
          } else if (!beforeWrite) {
            req.end(body);
          } else {
            void (async () => {
              try {
                const permitted = await beforeWrite(job, signal);
                if (req.destroyed) return;
                if (signal.aborted) req.destroy(new CallbackTransportError('timeout'));
                else if (permitted !== true) req.destroy(new CallbackTransportError('destination_blocked'));
                else req.end(body);
              } catch (error) {
                if (!req.destroyed) req.destroy(transportFailure(error, signal));
              }
            })();
          }
        });
      });
    });
  } finally {
    agent.destroy();
  }
}

export function createCallbackSender({
  callbackOrigin,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  createResolver = () => new Resolver(),
  request = httpsRequest,
  beforeWrite,
}) {
  if (!trustedCallbackOrigin(callbackOrigin)) throw new CallbackTransportError('destination_blocked');
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > DEFAULT_TIMEOUT_MS ||
      (beforeWrite !== undefined && typeof beforeWrite !== 'function')) {
    throw new CallbackTransportError('invalid_request');
  }

  return async function send(job, cancellation) {
    const target = trustedCallbackTarget(job?.url);
    if (!target || target.origin !== callbackOrigin) throw new CallbackTransportError('destination_blocked');
    if (!['event', 'verification'].includes(job.kind) || typeof job.body !== 'string' ||
        Buffer.byteLength(job.body) > MAX_REQUEST_BYTES) throw new CallbackTransportError('invalid_request');
    const body = Buffer.from(job.body, 'utf8');
    const headers = buildHeaders(job.headers, body);
    const deadline = AbortSignal.timeout(timeoutMs);
    const signal = cancellation ? AbortSignal.any([cancellation, deadline]) : deadline;

    try {
      const destination = await resolveDestination(target.hostname, signal, createResolver);
      return await sendPinned({ target, destination, headers, body, job, signal, beforeWrite }, request);
    } catch (error) {
      throw transportFailure(error, signal);
    }
  };
}

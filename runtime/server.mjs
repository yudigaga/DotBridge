import { readFileSync, mkdirSync, lstatSync, realpathSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createServer } from 'node:https';
import { registerHooks } from 'node:module';
import { isAbsolute, join, resolve } from 'node:path';
import { createDurableNamespace } from './durable.mjs';
import { createOAuthKV, createRateLimit } from './kv.mjs';
import { workerConfig } from './config.mjs';
import { createProactiveOutbox } from './proactive-outbox.mjs';

const workerModule = new URL('./v21-worker.mjs', import.meta.url);
const shim = new URL('./worker-shim.mjs', import.meta.url).href;
const expectedDigest = '4038d82554ffc010c0fac1b433fe77221429184ded8eb0de991f5889759b1198';
if (createHash('sha256').update(readFileSync(workerModule)).digest('hex') !== expectedDigest) throw new Error('worker_bundle_hash_mismatch');
const hook = registerHooks({
  resolve(specifier, context, next) {
    return specifier === 'cloudflare:workers' && context.parentURL === workerModule.href
      ? { url: shim, shortCircuit: true } : next(specifier, context);
  },
});
let worker;
try { worker = await import(workerModule.href); } finally { hook.deregister(); }

const privateControls = '/personal/controls';
const capacity = 64 * 1024;

function parseOwnerProbe(raw) {
  try {
    const value = typeof raw === 'string' && JSON.parse(raw);
    if (value && Object.keys(value).length === 4 &&
        typeof value.subscriptionId === 'string' && /^sub_[a-f0-9]{64}$(?![\s\S])/u.test(value.subscriptionId) &&
        typeof value.markerHash === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value.markerHash) &&
        Number.isSafeInteger(value.openedAt) && value.openedAt > 0 &&
        Number.isSafeInteger(value.expiresAt) && value.expiresAt > value.openedAt &&
        value.expiresAt - value.openedAt <= 300_000) return value;
  } catch { /* An invalid probe stays closed. */ }
  return null;
}

function secureDirectory(path) {
  if (!isAbsolute(path) || resolve(path) !== path) throw new Error('state_directory_invalid');
  mkdirSync(path, { mode: 0o700, recursive: true });
  const st = lstatSync(path);
  if (!st.isDirectory() || realpathSync(path) !== path || (process.getuid &&
      (st.uid !== process.getuid() || (st.mode & 0o077) !== 0))) throw new Error('state_directory_unavailable');
}

async function readBody(request) {
  if (Number(request.headers['content-length']) > capacity) throw new Error('request_too_large');
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > capacity) throw new Error('request_too_large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

function errorResponse(res, status) {
  res.writeHead(status, { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: status === 500 ? 'unavailable' : 'request_rejected' }));
}

export async function createStandalone({
  config, directory, tls, allowBusiness = false, allowProactive = false, proactiveBindingFingerprint, ownerProbe,
  diagnostic = () => {},
}) {
  const env = workerConfig(config);
  if (ownerProbe !== undefined) env.DOTBRIDGE_OWNER_PROBE = parseOwnerProbe(ownerProbe);
  secureDirectory(directory);
  const jobs = new Set();
  let writes = Promise.resolve();
  const resources = [];

  async function cleanup() {
    await writes;
    await Promise.allSettled([...jobs]);
    for (const resource of resources.reverse()) await resource.close();
  }

  try {
    env.OAUTH_KV = createOAuthKV(join(directory, 'oauth.sqlite'));
    resources.push(env.OAUTH_KV);
    env.OAUTH_RATE_LIMITER = createRateLimit(join(directory, 'rate.sqlite'), { limit: 30, periodMs: 60_000 });
    resources.push(env.OAUTH_RATE_LIMITER);
    env.DOTBRIDGE_STORE = createDurableNamespace({ Store: worker.PersonalStore, env, directory, namespace: 'messages' });
    resources.push(env.DOTBRIDGE_STORE);
    env.CALLBACK_RELAY = createDurableNamespace({ Store: worker.RelayMailbox, env, directory, namespace: 'relay' });
    resources.push(env.CALLBACK_RELAY);
    if (allowBusiness && allowProactive === true && env.PROACTIVE_DISPATCH_KEY_SHA256 && typeof proactiveBindingFingerprint === 'string' &&
        /^[a-f0-9]{64}$(?![\s\S])/u.test(proactiveBindingFingerprint)) {
      try {
        const outbox = createProactiveOutbox(join(directory, 'proactive.sqlite'));
        resources.push(outbox);
        env.DOTBRIDGE_PROACTIVE_OUTBOX = outbox;
        env.DOTBRIDGE_PROACTIVE_BINDING_FINGERPRINT = proactiveBindingFingerprint;
      } catch {
        diagnostic('proactive_outbox_unavailable');
      }
    }
    const closed = { ...env, PERSONAL_FORWARDING_ALLOWED: 'false', PERSONAL_REPLY_ALLOWED: 'false' };
    const dispatch = (request, runtimeEnv) => worker.default.fetch(request, runtimeEnv, {
      waitUntil(operation) {
        const job = Promise.resolve(operation).catch(() => diagnostic('background_failed')).finally(() => jobs.delete(job));
        jobs.add(job);
      },
      passThroughOnException() {},
    });
    if (!allowBusiness || ownerProbe !== undefined) {
      const stopped = await dispatch(new Request(new URL(privateControls, config.origin), {
        method: 'POST', headers: { Authorization: `Bearer ${config.keys.peerOps}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'off', repliesEnabled: false }),
      }), closed);
      const state = await stopped.json();
      if (stopped.status !== 200 || state.mode !== 'off' || state.repliesEnabled !== false) throw new Error('closed_state_unavailable');
    }

    const expectedHost = new URL(config.origin).host;
    const server = createServer({ minVersion: 'TLSv1.2', ...tls, maxHeaderSize: 16_384,
      headersTimeout: 10_000, requestTimeout: 30_000 }, async (incoming, outgoing) => {
      try {
        if (incoming.headers.host !== expectedHost || !incoming.url?.startsWith('/') || incoming.url.startsWith('//')) {
          return errorResponse(outgoing, 421);
        }
        const url = new URL(incoming.url, config.origin);
        if (url.origin !== config.origin) return errorResponse(outgoing, 421);
        const headers = new Headers();
        for (let i = 0; i < incoming.rawHeaders.length; i += 2) headers.append(incoming.rawHeaders[i], incoming.rawHeaders[i + 1]);
        const method = incoming.method;
        const body = method === 'GET' || method === 'HEAD' ? undefined : await readBody(incoming);
        const request = new Request(url, { method, headers, body });

        // Registration/refresh/revocation sequences use the same DB and must not interleave.
        // Subscribe can wait for the separate callback relay, so its requests stay concurrent.
        const oauth = url.pathname === '/authorize' || url.pathname.startsWith('/oauth/');
        const business = url.pathname.startsWith('/personal/') && method !== 'GET';
        const serve = () => dispatch(request, !allowBusiness && business ? closed : env);
        const result = oauth ? writes.then(serve) : serve();
        if (oauth) writes = result.then(() => {}, () => {});
        const response = await result;
        const head = Object.fromEntries(response.headers);
        if (response.headers.has('set-cookie')) head['set-cookie'] = response.headers.getSetCookie();
        outgoing.writeHead(response.status, head);
        outgoing.end(method === 'HEAD' ? undefined : Buffer.from(await response.arrayBuffer()));
      } catch (error) {
        if (outgoing.headersSent) outgoing.destroy();
        else if (error?.message === 'request_too_large') errorResponse(outgoing, 413);
        else { diagnostic('request_failed'); errorResponse(outgoing, 500); }
      }
    });
    let closing;
    return {
      server,
      close() {
        if (!closing) closing = (async () => {
          if (server.listening) await new Promise((done, fail) => server.close((error) => error ? fail(error) : done()));
          await cleanup();
        })();
        return closing;
      },
    };
  } catch (error) {
    await cleanup();
    throw error;
  }
}

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { request } from 'node:https';
import { join } from 'node:path';

export const origin = 'https://dotbridge.test';
export const redirect = 'https://oauth-client.test/callback';
export const callbackOrigin = 'https://connectors.api.openai.com';
const scope = 'personal:subscribe personal:reply';
export const eventName = 'dotbridge.personal_message.created';
export const key = () => randomBytes(32).toString('base64url');

export async function certificate(directory, { client = false } = {}) {
  const gitOpenSSL = 'C:/Program Files/Git/usr/bin/openssl.exe';
  const openssl = process.env.OPENSSL ?? (process.platform === 'win32' && existsSync(gitOpenSSL) ? gitOpenSSL : 'openssl');
  const prefix = client ? 'executor' : 'local';
  const privateKey = join(directory, prefix + '-key.pem');
  const pem = join(directory, prefix + '-cert.pem');
  execFileSync(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', client ? '/CN=DotBridge isolated executor' : '/CN=dotbridge.test',
    '-addext', client ? 'extendedKeyUsage=clientAuth' : 'subjectAltName=DNS:dotbridge.test',
    '-keyout', privateKey, '-out', pem], { stdio: 'ignore' });
  return { key: await readFile(privateKey), cert: await readFile(pem) };
}

export function loopback(port, cert, clientIdentity) {
  return (where, options = {}) => new Promise((ok, fail) => {
    const url = new URL(where, origin);
    assert.equal(url.origin, origin);
    const headers = new Headers(options.headers);
    if (!headers.has('host')) headers.set('host', url.host);
    const req = request({ hostname: '127.0.0.1', port, path: url.pathname + url.search, servername: url.hostname,
      ca: cert, ...clientIdentity, method: options.method ?? 'GET', headers: Object.fromEntries(headers), signal: options.signal }, (res) => {
      const chunks = [];
      res.on('data', (x) => chunks.push(x));
      res.on('error', fail);
      res.on('end', () => {
        const outputHeaders = new Headers();
        for (let i = 0; i < res.rawHeaders.length; i += 2) outputHeaders.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
        ok(new Response(chunks.length ? Buffer.concat(chunks) : null, { status: res.statusCode, headers: outputHeaders }));
      });
    });
    req.on('error', fail);
    req.end(options.body);
  });
}

export function jsonPost(body, token) {
  return { method: 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body) };
}

export async function authorize(fetcher, owner, requestedScope = scope) {
  const registration = await fetcher('/oauth/register', jsonPost({ redirect_uris: [redirect],
    token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'] }));
  assert.equal(registration.status, 201);
  const { client_id } = await registration.json();
  const verifier = key();
  const resource = origin + '/mcp';
  const consent = await fetcher('/authorize?' + new URLSearchParams({ response_type: 'code', client_id, redirect_uri: redirect,
    resource, scope: requestedScope, code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', state: randomUUID() }));
  assert.equal(consent.status, 200);
  const handle = (await consent.text()).match(/name="handle" value="([^"]+)"/)?.[1];
  assert.ok(handle);
  const form = (path, fields, headers = {}) => fetcher(path, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
    body: new URLSearchParams(fields).toString() });
  const grant = await form('/authorize', { handle, decision: 'approve', ownerKey: owner },
    { Cookie: consent.headers.getSetCookie()[0].split(';')[0], Origin: origin });
  assert.equal(grant.status, 303);
  const code = new URL(grant.headers.get('location')).searchParams.get('code');
  const first = await form('/oauth/token', { grant_type: 'authorization_code', code, code_verifier: verifier, client_id, redirect_uri: redirect, resource });
  assert.equal(first.status, 200);
  const previous = await first.json();
  const refreshed = await form('/oauth/token', { grant_type: 'refresh_token', refresh_token: previous.refresh_token, client_id, resource });
  assert.equal(refreshed.status, 200);
  const current = await refreshed.json();
  assert.ok(current.access_token && current.refresh_token);
  assert.notEqual(current.access_token, previous.access_token);
  return { access: current.access_token, refresh: current.refresh_token, clientId: client_id, resource };
}

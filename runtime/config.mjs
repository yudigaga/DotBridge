import { createHash } from 'node:crypto';
import { constants, closeSync, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { isIP } from 'node:net';
import { isAbsolute, join, posix } from 'node:path';
import { trustedCallbackOrigin } from '../src/callback-origin.js';
import { ownerPeerBinding } from '../wechat/scope.js';

const systemdCredentialsRoot = '/run/credentials';
const seoulCredentials = `${systemdCredentialsRoot}/dotbridge-api.service`;
const proactiveCredentials = `${systemdCredentialsRoot}/dotbridge-proactive-dispatch.service`;
const peerCredentials = `${systemdCredentialsRoot}/dotbridge-peer.service`;

export function independentOrigin(value) {
  const url = typeof value === 'string' ? URL.parse(value) : null;
  if (!url || url.origin !== value || url.protocol !== 'https:' || url.port || isIP(url.hostname) ||
      !url.hostname.includes('.') || url.hostname.endsWith('.') || url.hostname.endsWith('.workers.dev')) return null;
  return url.origin;
}

function isSeoulSystemdCredential(directory, name, fd, file) {
  const expected = directory === seoulCredentials ||
    (directory === proactiveCredentials && name === 'proactive-dispatch-key') ||
    (directory === peerCredentials && name === 'build-delivery-config');
  if (process.platform !== 'linux' || !expected ||
      process.env.CREDENTIALS_DIRECTORY !== directory || (file.mode & 0o7777) !== 0o440 ||
      file.uid !== 0 || file.gid !== 0) return false;

  try {
    const parent = lstatSync(systemdCredentialsRoot);
    const projection = lstatSync(directory);
    if (!parent.isDirectory() || parent.uid !== 0 || parent.gid !== 0 || (parent.mode & 0o022) !== 0 ||
        !projection.isDirectory() || projection.uid !== 0 || projection.gid !== 0 ||
        (projection.mode & 0o7777) !== 0o550 || projection.dev !== file.dev || realpathSync(directory) !== directory) return false;

    // The opened file must belong to the unit's read-only credential mount.
    const id = /^mnt_id:[ \t]+(\d+)$/m.exec(readFileSync(`/proc/self/fdinfo/${fd}`, 'utf8'))?.[1];
    if (!id) return false;
    const mount = readFileSync('/proc/self/mountinfo', 'utf8').split('\n').find((line) => line.startsWith(`${id} `));
    if (!mount) return false;
    const [fields, filesystem] = mount.split(' - ');
    const [, , , , mountPoint, options] = fields.split(' ');
    const type = filesystem?.split(' ')[0];
    const flags = new Set(options?.split(','));
    return mountPoint === directory && (type === 'tmpfs' || type === 'ramfs') &&
      ['ro', 'nosuid', 'nodev', 'noexec'].every((flag) => flags.has(flag));
  } catch {
    return false;
  }
}

export function credential(directory, name, maxBytes = 1024) {
  if (!directory || !isAbsolute(directory) || !/^[a-z-]+$/.test(name)) throw new Error('credential_directory_unavailable');
  const projection = posix.resolve(directory);
  const dispatchKey = name === 'proactive-dispatch-key';
  const withinProjections = projection === systemdCredentialsRoot || projection.startsWith(systemdCredentialsRoot + '/');
  if ((projection === proactiveCredentials && !dispatchKey) ||
      (projection === peerCredentials && (directory !== projection || name !== 'build-delivery-config')) ||
      (dispatchKey && withinProjections && (directory !== projection ||
        (projection !== seoulCredentials && projection !== proactiveCredentials)))) throw new Error('credential_directory_unavailable');
  const fd = openSync(join(directory, name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size < 1 || stat.size > maxBytes ||
        (process.platform !== 'win32' && (stat.mode & 0o077) !== 0 &&
          !isSeoulSystemdCredential(directory, name, fd, stat))) throw new Error('credential_file_unavailable');
    return readFileSync(fd, 'utf8').trim();
  } finally { closeSync(fd); }
}

export function workerConfig({ origin, redirect, callbackOrigin, binding, keys }) {
  if (!independentOrigin(origin) || !trustedCallbackOrigin(callbackOrigin)) throw new Error('origin_configuration_invalid');
  const redirectUrl = typeof redirect === 'string' ? URL.parse(redirect) : null;
  if (!redirectUrl || redirectUrl.href !== redirect || redirectUrl.protocol !== 'https:' ||
      redirectUrl.username || redirectUrl.password || redirectUrl.hash) throw new Error('oauth_redirect_invalid');
  const route = ownerPeerBinding(binding);
  if (!route) throw new Error('owner_binding_invalid');
  const values = [keys?.owner, keys?.peerOps, keys?.adapter, keys?.relay, ...(keys?.ops === undefined ? [] : [keys.ops])];
  if (!values.every((x) => typeof x === 'string' && /^[A-Za-z0-9_-]{43}$/.test(x)) || new Set(values).size !== values.length) {
    throw new Error('credentials_invalid');
  }
  const hash = (key) => createHash('sha256').update(key).digest('hex');
  const dispatch = keys.proactiveDispatch;
  const dedicatedDispatch = typeof dispatch === 'string' && dispatch.length === 43 &&
    /^[A-Za-z0-9_-]{43}$/u.test(dispatch) && !values.includes(dispatch);
  const { accountId, botId, senderId } = route;
  return {
    DOTBRIDGE_PROFILE: 'personal', PUBLIC_ORIGIN: origin, OAUTH_REDIRECT_URI: redirect, CALLBACK_ORIGIN: callbackOrigin,
    OWNER_KEY_SHA256: hash(keys.owner), PERSONAL_PEER_OPS_KEY_SHA256: hash(keys.peerOps),
    PERSONAL_ADAPTER_KEY_SHA256: hash(keys.adapter), RELAY_KEY_SHA256: hash(keys.relay),
    ...(keys.ops === undefined ? {} : { OPS_KEY_SHA256: hash(keys.ops) }),
    ...(dedicatedDispatch ? { PROACTIVE_DISPATCH_KEY_SHA256: hash(dispatch) } : {}),
    PERSONAL_PEER_BINDING: JSON.stringify({ accountId, botId, senderId }), PERSONAL_PROJECTS: '[]',
    CALLBACK_RELAY_ENABLED: 'true', PERSONAL_FORWARDING_ALLOWED: 'true', PERSONAL_REPLY_ALLOWED: 'true',
    PERSONAL_OWNER_COMMAND_TRANSPORT: 'enabled',
  };
}

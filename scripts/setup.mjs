import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { createSecureContext } from 'node:tls';
import { parseArgs, parseEnv } from 'node:util';
import { openQrCredentialStore } from '../offline/ilink/credential-store.js';
import { ownerAttachmentBindingKey } from '../offline/ilink/personal-file-bridge.mjs';
import { credential, independentOrigin, workerConfig } from '../runtime/config.mjs';
import { trustedCallbackOrigin } from '../src/callback-origin.js';
import { ownerPeerBinding } from '../wechat/scope.js';

const home = resolve(homedir());
const config = join(home, '.config', 'dotbridge');
const creds = join(config, 'credentials');
const state = join(home, '.local', 'state', 'dotbridge');
const ilink = join(state, 'ilink');
const sqlite = join(state, 'runtime');
const names = { owner:'owner-key', peerOps:'peer-ops-key', adapter:'adapter-key',
  relay:'relay-token', proactiveDispatch:'proactive-dispatch-key' };
const usage = '用法：node scripts/setup.mjs init --origin https://域名 --redirect 完整回调地址 [--callback 回调来源]，或使用 check、bindings。';
class SetupError extends Error {}
const stop = message => { throw new SetupError(message); };

function privateEntry(path, directory) {
  const info = lstatSync(path);
  if ((directory ? !info.isDirectory() : !info.isFile() || info.nlink !== 1) ||
      realpathSync(path) !== path || (process.geteuid &&
      (info.uid !== process.geteuid() || (info.mode & 0o077) !== 0))) stop('请检查配置和状态目录的实际路径、所有者及私有权限。');
}

function save(path, text) {
  writeFileSync(path, text, { flag:'wx', mode:0o600 });
}

function environment(file, values) {
  const lines = Object.entries(values).map(([key,value]) => key+'="'+value+'"');
  save(join(config, file + '.env'), lines.join('\n') + '\n');
}

function init(args) {
  let options;
  try {
    options = parseArgs({ args, options: { origin:{type:'string'}, redirect:{type:'string'},
      callback:{type:'string',default:'https://connectors.api.openai.com'} } }).values;
  } catch { stop(usage); }
  const { origin, redirect, callback } = options;
  const url = URL.parse(redirect);
  if (!independentOrigin(origin) || !trustedCallbackOrigin(callback) || !url || url.protocol !== 'https:' ||
      url.href !== redirect || url.username || url.password || url.hash || /["\r\n]/u.test(home + redirect)) stop(usage);
  if (existsSync(config) || existsSync(state)) stop('已有点桥配置或状态目录，初始化已停止。升级请保留原目录。');
  for (const dir of [join(home,'.config'), join(home,'.local'), join(home,'.local','state')]) {
    if (!existsSync(dir)) mkdirSync(dir,{mode:0o700});
    const info = lstatSync(dir);
    if (!info.isDirectory() || realpathSync(dir) !== dir || process.geteuid &&
        (info.uid !== process.geteuid() || info.mode & 0o022)) stop('请使用本人拥有且不可由其他用户写入的家目录。');
  }
  for (const dir of [config,creds,state,ilink,sqlite,join(state,'attachments')]) {
    mkdirSync(dir,{mode:0o700});
    privateEntry(dir,true);
  }
  const keys = {};
  for (const [role, name] of Object.entries(names)) {
    keys[role] = randomBytes(32).toString('base64url');
    save(join(creds,name),keys[role]+'\n');
  }
  const shared = { DOTBRIDGE_PUBLIC_ORIGIN:origin, DOTBRIDGE_ILINK_STATE_PARENT:ilink };
  environment('api', { ...shared, CREDENTIALS_DIRECTORY:creds, DOTBRIDGE_OAUTH_REDIRECT_URI:redirect,
    DOTBRIDGE_CALLBACK_ORIGIN:callback, DOTBRIDGE_SQLITE_DIRECTORY:sqlite,
    DOTBRIDGE_HTTPS_BIND:'127.0.0.1', DOTBRIDGE_HTTPS_PORT:8443,
    DOTBRIDGE_ALLOW_BUSINESS:0, DOTBRIDGE_ALLOW_PROACTIVE:0 });
  environment('relay', { DOTBRIDGE_PUBLIC_ORIGIN:origin, DOTBRIDGE_WORKER_ORIGIN:origin,
    DOTBRIDGE_CALLBACK_ORIGIN:callback, CREDENTIALS_DIRECTORY:creds, DOTBRIDGE_PERSONAL_RELAY_ENABLED:0 });
  environment('peer', { ...shared, DOTBRIDGE_PEER_ORIGIN:origin, DOTBRIDGE_PEER_ADAPTER_KEY:keys.adapter,
    DOTBRIDGE_PEER_OPS_KEY:keys.peerOps, DOTBRIDGE_PEER_DM_CONFIRMED:0, DOTBRIDGE_PEER_CONTEXT_CACHE:0 });
  environment('proactive', { ...shared, DOTBRIDGE_PEER_ORIGIN:origin, DOTBRIDGE_ALLOW_PROACTIVE_DISPATCH:0 });
  console.log('初始化完成。收发默认关闭。下一步请配置证书并在私人终端完成本人扫码。');
}

async function inspect(action) {
  for (const dir of [config,creds,state,ilink,sqlite]) privateEntry(dir,true);
  const load = name => {
    const path = join(config,name+'.env');
    privateEntry(path,false);
    return parseEnv(readFileSync(path,'utf8'));
  };
  const api = load('api');
  const origin = api.DOTBRIDGE_PUBLIC_ORIGIN;
  if (api.DOTBRIDGE_ILINK_STATE_PARENT !== ilink || api.CREDENTIALS_DIRECTORY !== creds ||
      api.DOTBRIDGE_SQLITE_DIRECTORY !== sqlite) stop('配置路径与初始化目录不符。');
  const pairing = await (await openQrCredentialStore(ilink)).load();
  if (!pairing) stop('尚未配对。请先运行 scripts/pair.mjs。');
  const binding = {accountId:pairing.botId,botId:pairing.botId,senderId:pairing.scannerId};
  const canonical = ownerPeerBinding(binding);
  const bindingKey = ownerAttachmentBindingKey(pairing);
  if (!canonical || !bindingKey) stop('无法核对本机配对。');
  const proactiveBindingFingerprint = createHash('sha256').update(JSON.stringify([pairing.pairingId,canonical])).digest('hex');
  if (action === 'bindings') {
    save(join(config,'bindings.json'), JSON.stringify({bindingKey,proactiveBindingFingerprint},null,2)+'\n');
    console.log('已生成私有 bindings.json，尚未启用可选功能。');
    return;
  }
  const relay = load('relay'), peer = load('peer'), dispatch = load('proactive');
  const keys = Object.fromEntries(Object.entries(names).map(([role,name])=>[role,credential(creds,name)]));
  const validated = workerConfig({ origin, redirect:api.DOTBRIDGE_OAUTH_REDIRECT_URI,
    callbackOrigin:api.DOTBRIDGE_CALLBACK_ORIGIN, binding, keys });
  if (!validated.PROACTIVE_DISPATCH_KEY_SHA256 || peer.DOTBRIDGE_PEER_ADAPTER_KEY !== keys.adapter ||
      peer.DOTBRIDGE_PEER_OPS_KEY !== keys.peerOps || relay.CREDENTIALS_DIRECTORY !== creds ||
      relay.DOTBRIDGE_CALLBACK_ORIGIN !== api.DOTBRIDGE_CALLBACK_ORIGIN ||
      [relay.DOTBRIDGE_PUBLIC_ORIGIN,relay.DOTBRIDGE_WORKER_ORIGIN].some(v=>v!==origin) ||
      [peer,dispatch].some(v=>v.DOTBRIDGE_PEER_ORIGIN!==origin || v.DOTBRIDGE_PUBLIC_ORIGIN!==origin ||
        v.DOTBRIDGE_ILINK_STATE_PARENT!==ilink)) stop('请核对四份配置文件的域名、路径和独立凭据。');
  if (api.DOTBRIDGE_ALLOW_PROACTIVE==='1' && api.DOTBRIDGE_PROACTIVE_BINDING_FINGERPRINT!==proactiveBindingFingerprint)
    stop('主动发送指纹与当前配对不一致。');
  try {
    const key = credential(creds,'tls-key',8192), cert = credential(creds,'tls-chain',65536);
    createSecureContext({key,cert});
    const leaf = new X509Certificate(cert);
    if (!leaf.checkHost(new URL(origin).hostname) || Date.now()<leaf.validFromDate || Date.now()>leaf.validToDate)
      stop('证书域名或有效期不匹配。');
  } catch (error) {
    if (error instanceof SetupError) throw error;
    stop('请检查 credentials/tls-key 与 tls-chain、文件权限和证书配对。');
  }
  console.log('本地检查通过。配对、独立凭据、配置与证书相符。公网信任链和客户端订阅需另行验证。');
}

try {
  const [action,...args] = process.argv.slice(2);
  if (action==='init') init(args);
  else if (['check','bindings'].includes(action) && !args.length) await inspect(action);
  else stop(usage);
} catch (error) {
  console.error(error instanceof SetupError ? error.message :
    error.code==='EEXIST' ? '目标已存在，未覆盖。' : '操作未完成。请核对运行用户、配置、配对和文件权限。');
  process.exitCode=1;
}

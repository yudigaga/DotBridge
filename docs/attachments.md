# 附件收件、会话交接与微信回传

先按[自托管与 MCP 接入](setup.md)完成本人配对、签名订阅和普通文字收发。下列功能按需开启，普通问答不依赖附件配置。

| 使用场景 | 需要接入的部分 |
| --- | --- |
| 在 dot 中读取收到的附件 | Linux 上的 API 和唯一 Peer、当前来信订阅、本人收件许可 |
| 把原件送到 Windows 项目会话 | 在收件基础上增加签票、专用接收端及宿主的会话委托权限 |
| 将授权的图片、文件或视频发回微信 | API 与 Peer 的上传和提交开关、当前签名来信及 dot 有权读取的原件 |

源码内置微信侧的收件、私有暂存、签票、分块传输和回传实现。Windows 接收端在下文称为 WEI。运行它需要自备 Windows 主机和能将其标准输入输出接入 dot 的受信私有连接。源码不附带云端账号、托管隧道、个人配置或项目访问权限。

## 配置和授权

从源码根目录操作。Linux 上用同一个服务用户运行 API 与 Peer。将 `$HOME/.local/state/dotbridge/attachments` 对应的**真实绝对路径**填入 `api.env` 与 `peer.env` 的 `DOTBRIDGE_ATTACHMENT_GRAY_DIR`。不能使用软链接，也不要把字面量 `$HOME` 写进环境文件。目录须由该服务用户持有，权限为 `0700`。示例配置默认关闭附件发送。

### 开启本人收件

仅在本人同意接收附件后执行。先在本机运行一次 `node scripts/setup.mjs bindings`。如已为当前配对生成 `$HOME/.config/dotbridge/bindings.json`，直接复用。请确认 API 正以 `auto` 模式接受当前绑定的本人来信。下面的命令按默认目录布局从当前配对和就绪接口核对订阅，仅新建 `owner-files.json`。如服务使用 systemd 的凭据投影，准备好可由当前服务用户读取的同一份 `peer-ops-key`，将下方的凭据目录改为其真实位置。

```bash
umask 077
node --env-file="$HOME/.config/dotbridge/api.env" --input-type=module <<'NODE'
import { createHash } from 'node:crypto';
import { readFile, writeFile, realpath, lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { credential, independentOrigin } from './runtime/config.mjs';
import { openQrCredentialStore } from './offline/ilink/credential-store.js';
import { ownerAttachmentBindingKey } from './offline/ilink/personal-file-bridge.mjs';
import { ownerPeerBinding } from './wechat/scope.js';
import { peerReadiness } from './offline/ilink/peer-readiness.js';
const dir = process.env.DOTBRIDGE_ATTACHMENT_GRAY_DIR;
const cfg = join(process.env.HOME, '.config/dotbridge');
const origin = independentOrigin(process.env.DOTBRIDGE_PUBLIC_ORIGIN);
const info = await lstat(dir);
if (!origin || await realpath(dir) !== dir || !info.isDirectory() ||
    info.uid !== process.geteuid() || (info.mode & 0o7777) !== 0o700 ||
    process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw Error('检查目录、域名和 TLS');
const { bindingKey } = JSON.parse(await readFile(join(cfg, 'bindings.json'), 'utf8'));
const pair = await (await openQrCredentialStore(process.env.DOTBRIDGE_ILINK_STATE_PARENT)).load();
if (!pair || !bindingKey || ownerAttachmentBindingKey(pair) !== bindingKey) throw Error('配对不符');
const route = ownerPeerBinding({ accountId: pair.botId, botId: pair.botId, senderId: pair.scannerId });
const expected = createHash('sha256').update(JSON.stringify(route)).digest('hex');
const probe = peerReadiness({ origin, timeoutMs: 5000, request: fetch,
  opsKey: credential(join(cfg, 'credentials'), 'peer-ops-key') });
const { state } = await probe(new AbortController().signal);
const sub = state?.subscription;
if (state?.bindingFingerprint !== expected || state.mode !== 'auto' || !state.repliesEnabled ||
    !/^sub_[a-f0-9]{64}$/.test(sub?.id) || !(sub.expiresAt > Date.now())) throw Error('收发或订阅未就绪');
const marker = { startsAt: Date.now(), subscriptionId: sub.id, bindingKey };
await writeFile(join(dir, 'owner-files.json'), JSON.stringify(marker), { flag: 'wx', mode: 0o600 });
NODE
```

`peer-readiness` 返回的 `bindingFingerprint` 只用于比对当前收发对象。收件许可使用本机 `bindings.json` 的 `bindingKey`。请勿把两个字段互换。目录内不能同时存在 `window.json` 与 `owner-files.json`。如果许可已存在，先核实其归属和在途交接，避免覆盖。更换配对或更换订阅编号后，要重新核实并签发许可。

按后续选定的功能补全环境变量后，先启动或重载 API，再启动唯一 Peer。刷新同一 MCP 连接，核对 `read_personal_attachment` 与来信事件的附件字段。新来信需由原订阅处理，授权包含 `personal:subscribe` 和 `personal:reply`。撤下 `owner-files.json` 可停止常规收件，停用前先核实未完成的交接。

## 把收到的附件交给原会话

### 选择交接方式

| 配置 | V2 按本次指令选会话 | V1 固定目标 |
| --- | --- | --- |
| API 和 Peer 的 `DOTBRIDGE_ATTACHMENT_HANDOFF` | `1` | `1` |
| API 和 Peer 的 `DOTBRIDGE_ATTACHMENT_HANDOFF_V2` | `1` | `0` |
| 仅 API 的 `DOTBRIDGE_INBOUND_HANDOFF_TICKET` | `2` | `1` |
| API 的目标凭据 | `inbound-handoff-inbox` | `inbound-handoff-ticket-config` |
| 普通文件单件上限 | 100 MiB | 10 MiB |

以下按 V2 从零配置。先在 dot 端确认一个已授权且能访问目标项目的原生宿主，取得真实 `hostId`。同一宿主上的目标会话可以按本次指令选择。只需要固定目标时看下方 V1 差异。没有可信的收件端时，保持签票和交接开关为 `0`。

### Linux 上建立 V2 签票凭据

在已核实的服务账号下，从源码根目录执行。示例只用于首次启用，不覆盖已有凭据。`inboxId` 标识本次安装的私有收件区。它与 `hostId` 一起写入 API 凭据和公钥交接文件。若已有签票密钥或收件配置，请先核对现有公钥及目标，不要用新密钥替换。

```bash
umask 077
read -r -p '已核实的目标 hostId > ' host_id
node --env-file="$HOME/.config/dotbridge/api.env" --input-type=module - "$host_id" <<'NODE'
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { openQrCredentialStore } from './offline/ilink/credential-store.js';
import { ownerAttachmentBindingKey } from './offline/ilink/personal-file-bridge.mjs';
import { isInboundHandoffInbox } from './runtime/inbound-handoff-ticket.mjs';
const cfg = join(process.env.HOME, '.config/dotbridge');
const keyPath = join(cfg, 'credentials/inbound-handoff-signing-key');
const inboxPath = join(cfg, 'credentials/inbound-handoff-inbox');
const pub = join(cfg, 'issuer.der');
const destination = join(cfg, 'receiver-install.json');
if ([keyPath, inboxPath, pub, destination].some(existsSync)) throw Error('已有交接文件，请核对原安装');
const { bindingKey } = JSON.parse(readFileSync(join(cfg, 'bindings.json'), 'utf8'));
const pair = await (await openQrCredentialStore(process.env.DOTBRIDGE_ILINK_STATE_PARENT)).load();
const inbox = { hostId: process.argv[2], inboxId: randomUUID() };
if (!bindingKey || ownerAttachmentBindingKey(pair) !== bindingKey || !isInboundHandoffInbox(inbox))
  throw Error('请核对原配对和宿主标识');
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const der = publicKey.export({ format: 'der', type: 'spki' });
const publicKeySha256 = createHash('sha256').update(der).digest('hex');
const save = (file, bytes) => writeFileSync(file, bytes, { flag: 'wx', mode: 0o600 });
save(keyPath, privateKey.export({ format: 'pem', type: 'pkcs8' }));
save(inboxPath, JSON.stringify({ bindingKey, ...inbox }));
save(pub, der);
save(destination, JSON.stringify({ ...inbox, publicKeySha256 }));
console.log('SPKI SHA-256', publicKeySha256);
NODE
```

让 API 的 `CREDENTIALS_DIRECTORY` 能读取上面两个 `inbound-handoff-*` 凭据。使用 systemd 时将它们加入该 API 单元的凭据投影。**私钥、配对和绑定信息只留在服务端。** 通过已认证的私有通道把 `issuer.der` 和 `receiver-install.json` 传给 Windows 接收账号，再独立核对公钥指纹和两个目标标识。

### Windows 上配置 V2 接收端

在已安装 Node.js 24.12 或以上的 Windows 电脑上解压同一完整包。只有下载的是源码时，才需在根目录运行 `npm ci --ignore-scripts`。使用将来实际运行 WEI 的普通 Windows 账号，以下 PowerShell 命令只在其本地应用数据目录下新建私有收件区。请先核实交接文件来自自己的服务端，输入其所在目录的绝对路径，再输入经独立核对的公钥 SHA-256。

```powershell
$ErrorActionPreference = 'Stop'
$source = Read-Host '交接文件目录'
$install = Get-Content -LiteralPath (Join-Path $source 'receiver-install.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$public = Join-Path $source 'issuer.der'
$pin = (Read-Host '已核实的公钥 SHA-256').Trim().ToLowerInvariant()
if ($pin -notmatch '^[0-9a-f]{64}$' -or $install.publicKeySha256 -ne $pin -or
    (Get-FileHash -LiteralPath $public -Algorithm SHA256).Hash -ne $pin -or
    (Get-Item -LiteralPath $public).Length -ne 44) { throw '公钥核对失败' }
$root = Join-Path $env:LOCALAPPDATA 'DotBridgeReceiver'
if (Test-Path -LiteralPath $root) { throw '目录已存在，请核对现有接收端' }
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true, $false)
$acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
New-Item -Path $root -ItemType Directory | Out-Null
Set-Acl -LiteralPath $root -AclObject $acl
$received = Join-Path $root 'received'
New-Item -Path $received -ItemType Directory | Out-Null
$key = Join-Path $root 'issuer.der'
[IO.File]::Copy($public, $key, $false)
$receiver = [ordered]@{
    privateRoot = $root
    receivedDirectory = $received
    publicKeyFile = $key
    publicKeySha256 = $pin
    ownerSid = $sid.Value
    mode = 'signed-original-v2'
    hostId = $install.hostId
    inboxId = $install.inboxId
}
$config = Join-Path $root 'receiver.json'
[IO.File]::WriteAllText($config, ($receiver | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
```

在受信的私有 MCP 连接中，指定源码根目录为工作目录，按下面的方式启动标准输入输出进程。同一账号可用 `$config = Join-Path $env:LOCALAPPDATA 'DotBridgeReceiver\receiver.json'` 重新取得配置绝对路径。若接入端分别填写程序和参数，程序填本机 Node.js 路径，参数依次填入口脚本的绝对路径、`--config`、配置文件绝对路径。

```powershell
node host/wei/wei-native-ticket-host.mjs --config "$config"
```

接入后核对 `get_wechat_original_intake_status`。V2 就绪应返回 `ready_for_signed_original`、匹配的 `hostId` 和 `inboxId`、`batchBytes=1048576`、`maxBytes=104857600` 和 `resumable=true`。目录为空时检查配置、所有者 SID 和公钥。`privateRoot` 必须在本账号的 `LOCALAPPDATA` 下，配置、公钥和接收目录必须位于私有根目录内且路径各异。根目录禁止继承权限，允许访问的主体仅限当前用户及 SYSTEM。路径中不可使用重解析点。

需要跨供应商查找时，在同一份 V2 配置内增设 `appServerExecutable`，值为本机已安装的 `codex.exe` 绝对路径。重新加载接收端后核对 `list_wechat_workspace_threads`。它仅提供当前账号未归档会话的目录元数据。没有原生项目归属的会话只接受与唯一已登记工作区根目录完全相符的工作目录。

### 在 dot 接入交接工具

1. 配好表中开关并重载两端，核对原订阅仍有效。用同一连接查 `tools/list`，应有 `record_personal_receipt`、`match_personal_inbound_attachment`、`read_personal_attachment` 和 `authorize_personal_inbound_handoff`。WEI 侧还需有 `get_wechat_original_intake_status`、`get_wechat_original_handoff_progress` 和 `collect_private_original_batch`。
2. 由受信宿主将实际工具映射到 [`runOwnerAttachmentHandoff`](../host/owner-attachment-handoff.mjs) 的 `tools`，必要时用 `toolAliases` 适配连接前缀。传入已验签来信的 `eventId` 和完整外层 `text`。该入口内部会登记回执，调用方不再另发接单消息。V2 传 `authoritativeRouting: true` 及 `resolveDestination`。用当前目录核实唯一的 `hostId,projectId,threadId`，有歧义时先向本人问清。配置文件本身不会创建云端任务或项目委托。
3. 在本人私聊引用一份文件，发送“请把我引用的日志交给示例应用里的启动排查会话，只核对文件名、大小和 SHA-256”。连续发送多份附件时写明类型和件数，例如“把上面的 1 个日志和 2 张图片交给示例应用里的启动排查会话”。日志和压缩包按日志类别匹配。核对回执尚未齐全时，入口在原事件有效期内等待同一批文件，不能用最新文件替代。
4. 交接以 1 MiB 分批。每张签票最多有效 90 秒。V2 已登记的交接可在原件、接收端和订阅授权仍有效时续签，从已确认偏移继续。只有全部原件长度和 SHA-256 均匹配、返回 `status: "saved"` 时，才由调用方在原生目录复核同一目标并交接一次。`saved` 只代表文件已保存。ZIP 内容由收到原件且获准分析的会话处理。

### V1 固定目标的差异

只向一个固定项目会话交件时，选择上表 V1 的开关。API 仍使用 Ed25519 私钥和相同的公钥核验方式。用 `inbound-handoff-ticket-config` 替代 V2 目标凭据，内容仅含 `projectLabel,hostId,projectId,threadId,pageId,bindingKey`。`pageId` 采用 `page_` 后接 32 个小写十六进制字符的真实标识。Windows 保留五个通用字段 `privateRoot,receivedDirectory,publicKeyFile,publicKeySha256,ownerSid`，将 V2 的 `mode,hostId,inboxId` 替换为 `target` 对象和 `pageId`。`target` 仅含 `hostId,projectId,threadId`，所有目标字段须与签票端相同。

调用 `runOwnerAttachmentHandoff` 时传 `projectLabel` 和含 `hostId,projectId,threadId,pageId` 的固定 `target`，不传 `resolveDestination`。引用文件后可用 `#示例项目 把这份附件交给原会话`。如固定目标不符，停止处理。

原生视频的引用、容量和回传方式见[微信原生视频](wechat-video.md)。

## 发送流程

### 启用内置回传

在 Linux 上按前文配置 API 与唯一 Peer 共用的附件目录。本人同意开启回传后，在 `api.env` 和 `peer.env` 都设置 `DOTBRIDGE_SELECTED_RESULT_UPLOAD=1` 和 `DOTBRIDGE_SELECTED_RESULT_SUBMIT=1`，另在 `api.env` 设置 `DOTBRIDGE_EVENT_AUTHORIZATION=1`。首次开通保持 `DOTBRIDGE_SELECTED_RESULT_STAGE_SHA256` 未设置。先重载 API，再重载 Peer。确认 Peer 的 `selected_result` 状态为 `mounted`，同一已授权的 MCP 连接可见下表各项。

回传使用本次真实微信私聊对应的发送上下文。项目文件的读取或生成由有权限的宿主完成。用户只要求取回已有文件时，直接选择唯一原件。一次回传不要求预先连接 Windows 接收端。发送到微信的目标由点桥按当前绑定确定。

| 顺序 | 工具 | 参数和结果 |
| --- | --- | --- |
| 1 | `record_personal_receipt` | `eventId`。同一次新来信只登记一次，已登记时复用。 |
| 2 | `reserve_personal_attachment_result` | `eventId, outerDigest`。明确要求回传时，先取得 `reserved` 才能准备一份原件。 |
| 3 | `begin_personal_attachment_upload` | `eventId, outerDigest, fileName, byteCount, sha256`。保存私有的 `uploadToken`，勿发到聊天或日志。 |
| 4 | `upload_personal_attachment_chunk` | `eventId, uploadToken, offset, chunkBase64`。从偏移 0 顺序发送，按下一段确认偏移继续。 |
| 5 | `get_personal_attachment_upload_progress` | 分块响应丢失时用原 `eventId, outerDigest, uploadToken` 只读查询。`receiving` 时从 `nextOffset` 继续。 |
| 6 | `submit_personal_attachment` | 只有已取得 `staged_not_sent` 且原件从未提交时，才用 `eventId, outerDigest, sha256` 提交一次。 |

`outerDigest` 是 `eventId`、一个 LF 换行和签名事件中的完整外层正文连接后的 UTF-8 SHA-256，不含被引用内容。`sha256` 是整件原始文件的 SHA-256，摘要均用小写十六进制。`submitted` 表示微信接口受理，手机显示需在微信侧核对。`duplicate`、`rejected` 或提交结果未知时，保留原记录，不另行预约或重发。分块进度查询不用于判断手机收件。

### 可选的私有附件提供方

以上内置流程可直接使用公开源码。需要将宿主自己的原件库或生成服务接入 Peer 时，才考虑 [`host/private-attachment-service.mjs`](../host/private-attachment-service.mjs) 的提供方接口。通常应保持 `DOTBRIDGE_NATIVE_ATTACHMENTS_SHA256` **未设置**。源码包不附带 `host/private-attachment-provider.mjs`。若自行实现，须导出 `createPrivateAttachmentProvider`，按代码要求核对模块及父目录的所有者和权限，配置模块摘要并启用 `DOTBRIDGE_PEER_CONTEXT_CACHE=1`。不要与内置提交路径重复注册同一回传能力。

### 私有暂存和恢复

API 在私有目录内的 `owner-attachment-uploads.sqlite` 中维护 `owner_attachment_chunks`。每块最多 128 KiB，写入事务提交后才确认进度。服务重启后，调用方仍需持有原上传凭据，原预约、配对、订阅和授权均须有效。查询和续传不会延长授权期限。上传结束前中断校验时，查询会指向尚未确认的最后一块。

API 按块核对总长度和 SHA-256，Peer 在提交时只读同一台账，再次校验后处理原件。完整性校验失败、上传到期或提交结束后清理暂存内容。API 启动时会清理已到期、失败和已发起提交的遗留分块。SQLite 可复用释放的空间，数据库文件可能保留原大小。为原件和数据库回滚日志留出磁盘空间。

升级时同时更新 API 与 Peer，保留当前台账。回退前暂停新上传，等待在途提交结束及暂存清空，再核对 `SELECT count(*) FROM owner_attachment_chunks` 为 0。旧版不会处理这张分块表。回退沿用当前台账，保留已消费的发送许可。

原生图片使用 PNG 或 JPEG。部署自己的项目工作流时，请自行接入经过授权的原件读取或生成过程。

普通文件最多 100 MiB，PNG 和 JPEG 内联图片最多 8 MiB。上传窗口仍以服务端返回的授权期限为准。普通文件暂时无法上传至 CDN 时，点桥最多尝试三次，每次使用新的上传地址。微信发送接口明确限流拒收或请求确定尚未发出时，可以用同一条消息标识再试一次。发送结果不明时保留原状态供查询。

如需回传 APK，在 Peer 上配置 `DOTBRIDGE_SELECTED_APK_JAVA`、`DOTBRIDGE_SELECTED_APK_VERIFIER` 和 `DOTBRIDGE_SELECTED_APK_CERT_SHA256`。使用本机 Java、Android SDK 的 APK 验签工具，以及受信签名证书的 SHA-256 指纹。可通过 `DOTBRIDGE_SELECTED_APK_ADDITIONAL_CERT_SHA256S` 配置多个受信指纹，以逗号分隔。发送前会检查 APK v2 或 v3 签名。

## 查看日志

API 的 `dotbridge.personal_receipt` 记录首次回执或拒绝原因。按相同 `trace` 核对 `dotbridge.personal_message` 中的入站、回调和回复阶段。Peer 的 `attachment_peer` 记录订阅、配对、授权、验签、原件和暂存检查。沿同一次提交的关联值查找首个拒绝阶段，再看最终结果。

`attachment_cdn_upload` 会记录 `upload_socket_ready`、`upload_body_queued`、`upload_response_headers`。本地写入只说明请求体已交给本地 socket。收到响应头后可读取 HTTP 状态码，原生提交结果在 `attachment_submit` 中查看。

Linux 上可通过 `/usr/bin/ss` 补充本次连接的 TCP 进度。工具不可用时，其余日志和传输流程照常工作。

日志使用脱敏关联值，排障时无需复制签名上传地址、正文、配对或授权数据。

# 自托管与 MCP 接入

已有可用的 dot 连接，可以直接看[微信用法](#在微信中验证)。第一次部署按 API → 签名回调中继 → OAuth 与订阅 → 微信 Peer 的顺序操作。

## 1. 准备环境和配对

- 安装 Node.js 24.12 或以上。ZIP 日志预览依赖 `fflate`，运行合成测试还需要 OpenSSL。
- 准备一个自己控制的 HTTPS 域名和对应的 PEM 私钥及证书链。对外使用标准 443 端口。`DOTBRIDGE_PUBLIC_ORIGIN` 填完整来源，例如 `https://bridge.example.invalid`，不带路径或末尾斜杠。
- 准备支持远程 MCP 和 OAuth 的接入端，记录它给出的**完整 OAuth 回调 URI**。微信到 dot 的自动转发还需要接入端支持 `events/subscribe` 签名 webhook。
- 先通过宿主可信的 iLink 授权流程完成本人 ClawBot 私聊配对。源码提供配对记录的读取和持久化接口，首次扫码由宿主完成。API 与 Peer 指向同一个 `DOTBRIDGE_ILINK_STATE_PARENT`。该父目录须归运行用户所有。宿主可通过[配对存储接口](../offline/ilink/credential-store.js)保存经授权获得的配对记录，接口会创建权限 `0700` 的配对子目录和 `0600` 的记录文件。API 缺少有效配对会停止启动。

使用正式源码包或主分支源码。克隆时保留 LF 换行，因为 API 启动会校验内嵌 Worker 的字节内容。

```bash
git clone --config core.autocrlf=false https://github.com/yudigaga/DotBridge.git
cd DotBridge
npm ci
npm test
```

## 2. 配置并启动 HTTPS API

以下命令在 Linux 上以服务运行用户执行。首次初始化时，把环境文件、凭据和 SQLite 放在源码目录之外。

```bash
config_dir="$HOME/.config/dotbridge"
state_dir="$HOME/.local/state/dotbridge"
install -d -m 700 "$config_dir" "$config_dir/credentials" "$state_dir/runtime"
umask 077
cp examples/api.env.example "$config_dir/api.env"
cp examples/relay.env.example "$config_dir/relay.env"
cp examples/peer.env.example "$config_dir/peer.env"
(
  set -o noclobber
  for name in owner-key peer-ops-key adapter-key relay-token; do
    node -e 'process.stdout.write(require("node:crypto").randomBytes(32).toString("base64url") + "\n")' \
      > "$config_dir/credentials/$name" || exit 1
  done
)
```

四个凭据使用不同的 43 字符 Base64URL 值。把证书链 PEM 和对应的私钥复制为 `credentials/tls-chain` 与 `credentials/tls-key` 两个普通文件，权限设为 `0600`。

| 修改 `api.env` | 填写内容 |
| --- | --- |
| `CREDENTIALS_DIRECTORY` | 上述 `credentials` 目录的绝对路径 |
| `DOTBRIDGE_PUBLIC_ORIGIN` | 对外 HTTPS 来源 |
| `DOTBRIDGE_OAUTH_REDIRECT_URI` | 接入端给出的完整 HTTPS OAuth 回调，要精确匹配 |
| `DOTBRIDGE_CALLBACK_ORIGIN` | 签名 webhook 接收 URL 的 HTTPS 来源，只填协议和域名。域名须为 `openai.com`、`chatgpt.com` 或其子域，示例值为 `https://connectors.api.openai.com` |
| `DOTBRIDGE_SQLITE_DIRECTORY` | 上述 `runtime` 状态目录的绝对路径 |
| `DOTBRIDGE_ILINK_STATE_PARENT` | 宿主已有配对状态的父目录绝对路径 |
| `DOTBRIDGE_HTTPS_BIND` 和 `DOTBRIDGE_HTTPS_PORT` | 直连需要绑定 443 的权限。普通服务用户使用反代时可填 `127.0.0.1` 和 `8443`，由反代监听对外 443，验证 HTTPS 上游证书并保留公开域名的 `Host` |
| `DOTBRIDGE_ALLOW_BUSINESS` 和 `DOTBRIDGE_ALLOW_PROACTIVE` | 首次启动均用 `0` |

```bash
node --env-file="$HOME/.config/dotbridge/api.env" runtime/main.mjs
```

如果使用 systemd 的私有凭据投影，API 的服务单元名使用 `dotbridge-api.service`。

出现 `dotbridge https_closed_ready` 后，用自己的域名检查两个 OAuth 发现地址。它们应返回 JSON，且 HTTPS 证书能够通过客户端验证。

```bash
bridge_origin='https://bridge.example.invalid'
curl -fsS "$bridge_origin/.well-known/oauth-authorization-server"
curl -fsS "$bridge_origin/.well-known/oauth-protected-resource/mcp"
```

## 3. 启动中继并连接 MCP

在 `relay.env` 中把 `DOTBRIDGE_PUBLIC_ORIGIN` 和 `DOTBRIDGE_WORKER_ORIGIN` 都设为 API 的公开来源，把 `DOTBRIDGE_CALLBACK_ORIGIN` 设为与 API 相同的回调来源。添加 `CREDENTIALS_DIRECTORY`，指向含同一 `relay-token` 的凭据目录。设 `DOTBRIDGE_PERSONAL_RELAY_ENABLED=1` 后，在另一个终端启动。

```bash
node --env-file="$HOME/.config/dotbridge/relay.env" relay/personal-run.js
```

在接入端添加远程 MCP，地址为 `https://你的域名/mcp`，认证选 OAuth。在自己域名的授权页面由所有者输入 `owner-key`，本人收发使用 `personal:subscribe` 和 `personal:reply`。授权后的 MCP 请求是 HTTPS POST，使用 JSON-RPC 和 OAuth Bearer token。

| 要验证的能力 | MCP 接口 |
| --- | --- |
| 服务握手 | `initialize` |
| 查看回复工具 | `tools/list`，可看到 `record_personal_receipt` 和 `queue_personal_reply` |
| 查看本人微信事件 | `events/list`，事件名为 `dotbridge.personal_message.created` |
| 接收微信消息 | `events/subscribe`，连接端提供 webhook 地址和签名密钥，签名挑战通过后取得订阅 ID 和 `refreshBefore` |
| 给原私聊回复 | 用事件 ID 调 `record_personal_receipt`，再用同一事件 ID 调 `queue_personal_reply` |

连接端应在 `refreshBefore` 前续订。只支持普通 MCP 工具调用的客户端可以核对工具列表。自动微信转发需要连接端完成签名事件订阅。

## 4. 开启收发并启动 Peer

授权和签名订阅通过后，将 `api.env` 的 `DOTBRIDGE_ALLOW_BUSINESS` 改为 `1`，用同一 SQLite 目录重启 API。用 `peer-ops-key` 查询就绪状态。以下示例从本机文件读取凭据。

```bash
bridge_origin='https://bridge.example.invalid'
config_dir="$HOME/.config/dotbridge"

printf 'Authorization: Bearer %s\n' "$(cat "$config_dir/credentials/peer-ops-key")" |
  curl -fsS -H @- "$bridge_origin/personal/peer-readiness"
```

确认 `subscription` 有值且还未过期，再打开普通收发。

```bash
printf 'Authorization: Bearer %s\n' "$(cat "$config_dir/credentials/peer-ops-key")" |
  curl -fsS -H @- -H 'Content-Type: application/json' \
    --data '{"mode":"auto","repliesEnabled":true}' \
    "$bridge_origin/personal/controls"
```

把 `peer.env` 的 `DOTBRIDGE_PUBLIC_ORIGIN`、`DOTBRIDGE_PEER_ORIGIN` 都填为同一公开来源，配对目录与 API 一致。将 `adapter-key` 和 `peer-ops-key` 的内容分别作为 `DOTBRIDGE_PEER_ADAPTER_KEY` 和 `DOTBRIDGE_PEER_OPS_KEY` 通过权限为 `0600` 的配置文件或服务管理器提供。确认是已绑定的本人私聊后，设 `DOTBRIDGE_PEER_DM_CONFIRMED=1`。同一配对只运行一个 Peer 实例。

```bash
node --env-file="$HOME/.config/dotbridge/peer.env" offline/ilink/peer-run.js service
```

## 在微信中验证

1. 在已绑定的 ClawBot 本人私聊里发送 `@dot #示例项目 查一下进度`，将 `示例项目` 换成 dot 有权限访问的项目名。
2. 确认 dot 收到事件，回复回到原私聊。也可发送 `点桥：#示例项目 查一下进度`。自动模式支持直接以 `#项目名 指令` 开头。
3. 如需跟进某句话，在微信里引用该消息并发送追问。可核实的引用放在事件的 `quote` 字段。自动模式下，引用不可核实时仍会转发你自己写的普通正文。
4. 长回复按原文每片最多 1600 个 UTF‑8 字节顺序发送。单次入队的 `JSON.stringify(text)` 上限为 6400 个 UTF‑8 字节。某片发送失败或结果不明时会停止后续片。

## 可选主动派发

首次接通普通收发时保持主动派发关闭。主动发送只面向当前绑定的本人私聊，需要独立 `proactive-dispatch-key`、由宿主核实的当前绑定指纹，以及有效的同绑定私聊上下文。

启用时，API 设置 `DOTBRIDGE_ALLOW_BUSINESS=1`、`DOTBRIDGE_ALLOW_PROACTIVE=1` 和 `DOTBRIDGE_PROACTIVE_BINDING_FINGERPRINT`。Peer 设置 `DOTBRIDGE_PEER_CONTEXT_CACHE=1`。派发进程按 [proactive.env.example](../examples/proactive.env.example) 配置并设 `DOTBRIDGE_ALLOW_PROACTIVE_DISPATCH=1`，使用独立的 `dotbridge-proactive-dispatch.service` systemd 身份和凭据投影。连接端需重新明确授予 `personal:proactive`。使用 `queue_personal_proactive` 入队，用 `get_personal_proactive_status` 按同一 `requestId` 查询。出现 `pending_confirmation` 时，保留原请求并到手机确认收件。

以上收发和主动派发通过验证后，可按[长任务接续](task-resume.md)接入独立任务检查事件。

## 排查

| 现象 | 检查 |
| --- | --- |
| API 启动即退出 | 检查现有配对、目录权限、四个独立凭据、TLS 文件及 OAuth 回调。出现 `worker_bundle_hash_mismatch` 时检查源码换行。 |
| 外部访问返回 421 | 让代理传递与 `DOTBRIDGE_PUBLIC_ORIGIN` 一致的 `Host`，检查代理连接的是 HTTPS 上游。 |
| MCP 返回 401 或 403 | 检查 OAuth 是否完成、Bearer token 是否有效，以及当前操作所需的 scope。 |
| 开启转发返回 `subscription_required` | 检查中继是否启动、回调来源与签名挑战是否匹配、订阅是否过期。 |
| Peer 无法开始接收 | 检查 `peer-readiness` 中的 `mode=auto`、`repliesEnabled=true` 和有效 `subscription`，以及 Peer 的凭据和本人确认开关。 |

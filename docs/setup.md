# 从零部署点桥

这份教程从一台没有点桥数据的 Linux 主机开始。目标是先打通**一条本人微信私聊 → dot → 原私聊回复**，再按需要开通长任务、语音、视频和附件。已有部署请跳到[升级与回退](#升级与回退)，保留原配对和台账。

[完整包](#取得完整包) · [初始化](#初始化) · [配对和证书](#配对和证书) · [连接-dot](#连接-dot) · [启用微信](#启用微信) · [可选功能](#可选功能) · [排查](#排查)

## 开始前

| 需要准备 | 用途与确认方法 |
| --- | --- |
| Linux 主机、普通服务用户和 Node.js 24.12 或以上 | `node --version` 检查版本。示例用 Bash、`curl`、`unzip` 和 `sha256sum`。仅运行开发测试时需要 OpenSSL 命令。 |
| 一个独立域名、可用的证书链和私钥 | HTTPS 对外使用 443，证书须包含该域名。API 默认监听 `127.0.0.1:8443`，示例使用 Nginx 转发。 |
| 支持微信 ClawBot 的本人账号 | 首次配对需要在私人终端显示二维码，并在微信里扫码确认。服务器需要能访问微信 iLink 和相应的媒体服务。 |
| 有权限的 dot 接入端 | 须支持远程 MCP、OAuth 和签名事件订阅。先从接入端取得完整 OAuth 回调 URI 和事件回调来源。只能调用普通 MCP 工具的客户端不能自动接收微信。 |
| 可选的项目会话及文件接收端 | 普通问答无需 Windows 电脑。定向交件时另按[附件教程](attachments.md)配置私有接收端、MCP 通道和项目范围。 |

**三个地址不要混用。** 以下示例域名只作占位，不会提供实际服务。

| 字段 | 示例 | 谁提供 |
| --- | --- | --- |
| `--origin` | `https://bridge.example.invalid` | 你的点桥域名，不带路径、末尾斜杠、IP 或端口，不使用 `.workers.dev` |
| `--redirect` | `https://client.example.invalid/oauth/callback` | MCP 应用注册页面显示的完整 HTTPS OAuth 回调 URI，必须精确一致 |
| `--callback` | `https://connectors.api.openai.com` | 签名事件接收地址的来源，只填协议和域名。限定 `openai.com`、`chatgpt.com` 及其子域。 |

如果接入端要求先填服务地址才能显示 OAuth 回调，先填 `https://你的点桥域名/mcp`，取得实际回调后再完成初始化。不要把临时授权码作为配置。

## 取得完整包

从 [GitHub Releases](https://github.com/yudigaga/DotBridge/releases/latest) 下载文件名以 `-full.zip` 结尾的完整包及同一版本的 `SHA256SUMS`。以下命令均以同一普通用户执行。示例用户为 `dotbridge`，家目录为 `/home/dotbridge`。不要用 root 初始化后再换用户运行。

```bash
# 在放有两个下载文件的目录执行。只解压到新的空目录。
sha256sum -c SHA256SUMS
mkdir "$HOME/dotbridge"
unzip -q dotbridge-v23.0.0-full.zip -d "$HOME/dotbridge"
cd "$HOME/dotbridge"
sha256sum --quiet -c SHA256SUMS
node --version
```

两次校验都应成功。完整包自带所需 JavaScript 依赖，不再执行 `npm ci`。使用 GitHub 自动生成的源码或 Git 仓库时才需下列开发安装流程，二选一即可。

```bash
git clone --config core.autocrlf=false --branch v23.0.0 https://github.com/yudigaga/DotBridge.git "$HOME/dotbridge"
cd "$HOME/dotbridge"
sha256sum --quiet -c SHA256SUMS
npm ci --ignore-scripts
```

## 初始化

在点桥目录运行，先把示例值替换为实际值。初始化不会连接微信、注册应用、申请证书或启动服务。

```bash
cd "$HOME/dotbridge"
node scripts/setup.mjs init \
  --origin https://bridge.example.invalid \
  --redirect https://client.example.invalid/oauth/callback \
  --callback https://connectors.api.openai.com
```

成功后会看到“初始化完成”。命令不覆盖已有的配置或状态目录。不同部署使用各自的运行用户和配对。

| 相对于家目录的路径 | 内容 |
| --- | --- |
| `.config/dotbridge/api.env` | 域名、回调、TLS 凭据目录、SQLite 目录、配对路径和收发开关 |
| `.config/dotbridge/relay.env` | 中继目标、回调来源和凭据目录 |
| `.config/dotbridge/peer.env` | 微信连接地址、私聊确认开关及本机密钥，严禁公开 |
| `.config/dotbridge/proactive.env` | 可选主动派发配置，默认关闭 |
| `.config/dotbridge/credentials/` | 自动生成 `owner-key`、`peer-ops-key`、`adapter-key`、`relay-token` 和 `proactive-dispatch-key`。TLS 文件由部署者提供。 |
| `.local/state/dotbridge/` | 分开存放 `ilink` 配对、`runtime` 台账及 `attachments` 暂存 |

这些目录放在源码树外。保持私有目录 `0700`、密钥与环境文件 `0600`。示例配置可在 [examples](../examples) 查阅，初始化后无需再复制模板。不要将配置、二维码、数据库或任何密钥上传到 GitHub 或发进聊天。

## 配对和证书

在本人控制的交互终端运行下列命令。用本人微信扫码，完成手机端确认，按提示在终端确认保存。遇到验证码、已有绑定或其他服务地址时见[首次配对说明](pairing.md)。

```bash
cd "$HOME/dotbridge"
cfg="$HOME/.config/dotbridge"
node --env-file="$cfg/api.env" scripts/pair.mjs
```

将实际域名的 PEM 证书链和对应私钥放入凭据目录。以下路径须替换成你有权读取的文件。如果只有管理员能读，由管理员把副本安全交给服务用户，保持私钥权限。不要用软链接替代凭据文件。

```bash
cfg="$HOME/.config/dotbridge"
install -m 600 /path/to/fullchain.pem "$cfg/credentials/tls-chain"
install -m 600 /path/to/privkey.pem "$cfg/credentials/tls-key"
node scripts/setup.mjs check
```

`check` 只在本机核对本教程生成的四份配置、配对、独立凭据、证书与私钥匹配、域名和有效期。它不连接公网、不启动收发，也不能证明公网证书链已受信。采用原有自定义路径的部署请按实际配置逐项核对。

## 启动 API

保持 `api.env` 中 `DOTBRIDGE_ALLOW_BUSINESS=0`、`DOTBRIDGE_ALLOW_PROACTIVE=0`。默认不接受普通收发。下面示例每个前台服务使用独立终端，启动后保留该终端。

```bash
cd "$HOME/dotbridge"
node --env-file="$HOME/.config/dotbridge/api.env" runtime/main.mjs
```

看到 `dotbridge https_closed_ready` 后配置公网入口。用 [Nginx 示例](../examples/nginx.conf.example) 作为独立站点配置，替换域名、证书和系统 CA 路径。外网只需 443，反代与本机 API 之间也是 HTTPS，必须验证上游证书并保留原始公开域名。不要关闭 TLS 校验。证书续期时同步更新两处证书，按主机维护流程重新加载。

在另一个终端验证下面两个地址，均应返回 HTTP 200 和本域名的 OAuth 发现信息。

```bash
origin='https://bridge.example.invalid'
curl -fsS "$origin/.well-known/oauth-authorization-server"
curl -fsS "$origin/.well-known/oauth-protected-resource/mcp"
```

## 连接 dot

1. 在 `relay.env` 中仅把 `DOTBRIDGE_PERSONAL_RELAY_ENABLED` 改为 `1`。中继使用与 API 相同的公开来源、回调来源和 `relay-token`。在新的终端执行下列命令。

```bash
cd "$HOME/dotbridge"
node --env-file="$HOME/.config/dotbridge/relay.env" relay/personal-run.js
```

2. 在支持签名事件的接入端添加自己的远程 MCP，地址为 `https://你的点桥域名/mcp`，认证选 OAuth。确认浏览器打开自己的 HTTPS 域名后，在授权页面输入本机 `credentials/owner-key` 的值。只在可信终端读取该文件，不把内容作为命令行参数。
3. 普通收发授予 `personal:subscribe` 和 `personal:reply`。完成 `initialize`，检查 `tools/list` 包含 `record_personal_receipt`、`queue_personal_reply`。`events/list` 应包含 `dotbridge.personal_message.created`。
4. 在接入端为该来信事件创建一个处理任务。由接入端通过 `events/subscribe` 传入回调地址和签名密钥，参数 `{}`。通过签名挑战后保留订阅 ID，在 `refreshBefore` 前续订。无需重复创建同类任务。

最小来信处理示例可写成下面这段话，根据实际权限限定项目范围。

> 只处理验签通过的本人新来信。先用本次 eventId 登记一次回执。引用只作背景。普通问题在授权范围内回答，用同一 eventId 调用 queue_personal_reply 一次。无法确定目标时在微信问清楚，未确认提交结果时不要重复回复。

## 启用微信

将 `api.env` 的 `DOTBRIDGE_ALLOW_BUSINESS` 改为 `1`。停止刚才的闭态 API，使用同一目录和配置重新启动这个进程，确认输出 `dotbridge https_ready`。以下命令会使用本机 `peer-ops-key`，请在无录屏且关闭 shell 跟踪的私人终端执行。

```bash
origin='https://bridge.example.invalid'
cfg="$HOME/.config/dotbridge"
printf 'Authorization: Bearer %s\n' "$(cat "$cfg/credentials/peer-ops-key")" |
  curl -fsS -H @- "$origin/personal/peer-readiness"
```

确认 `subscription` 有值且 `expiresAt` 仍在未来。缺少订阅时先修复回调和授权。只有本人确认要开启私聊自动收发后，才执行以下请求。

```bash
printf 'Authorization: Bearer %s\n' "$(cat "$cfg/credentials/peer-ops-key")" |
  curl -fsS -H @- -H 'Content-Type: application/json' \
    --data '{"mode":"auto","repliesEnabled":true}' "$origin/personal/controls"
```

在 `peer.env` 中把 `DOTBRIDGE_PEER_DM_CONFIRMED` 改为 `1`。同一配对只运行一个 Peer。

```bash
cd "$HOME/dotbridge"
node --env-file="$HOME/.config/dotbridge/peer.env" offline/ilink/peer-run.js service
```

## 在微信中验证

先发送一条简单问题，确认本人私聊只收到一次回复。再引用回复追问，检查引用能否匹配。需要指定项目时用 `@dot #示例应用 查一下进度`，把示例名换成已获授权的项目名。自动模式也支持 `#示例应用 查一下进度`。

对照 API 与 Peer 同一条脱敏记录，分别确认入站、回调、回执和回复结果。服务正在运行或中继一次轮询成功都不能单独证明手机已收到。长回复优先按段落拆分，每段上限 1600 个 UTF-8 字节，整条 `JSON.stringify(text)` 不超过 6400 个 UTF-8 字节。

## 可选功能

### 主动派发和长任务

仅在本人准许主动通知且普通问答已打通时配置。首次生成本机绑定信息，已为同一配对生成过则直接使用。

```bash
cd "$HOME/dotbridge"
node scripts/setup.mjs bindings
```

1. 将私有 `bindings.json` 中的 `proactiveBindingFingerprint` 填入 `api.env` 的 `DOTBRIDGE_PROACTIVE_BINDING_FINGERPRINT`。该值绑定到本次配对，不能复制 `peer-readiness` 显示的对象摘要代替。
2. 将 `api.env` 中 `DOTBRIDGE_ALLOW_PROACTIVE` 改为 `1`，新增 `DOTBRIDGE_EVENT_AUTHORIZATION=1`。在 `peer.env` 中将 `DOTBRIDGE_PEER_CONTEXT_CACHE` 改为 `1`，在 `proactive.env` 中将 `DOTBRIDGE_ALLOW_PROACTIVE_DISPATCH` 改为 `1`。
3. 在没有在途操作时重载相应配置。使用下文的独立 systemd 派发服务，凭据为 `proactive-dispatch-key`。在接入端明确增加 `personal:proactive` 授权，复核原来信订阅，刷新工具目录。由同一授权单独订阅 `dotbridge.personal_task.due`。只改环境开关不会创建计划或授权。
4. 新的本人私聊可建立已核实的主动回复上下文。主动文字调用 `queue_personal_proactive`，同一次执行始终沿用原 `requestId`。查询用 `get_personal_proactive_status`。`submitted` 表示接口受理，`pending_confirmation` 或 `unknown` 只能核对原请求，不能换号重发。

[长任务及审批](task-resume.md) · [微信状态查询](owner-workflows.md) · [语音与长回复](wechat-text.md) · [消息时间线](workflow-evidence.md) · [定时通知对账](schedule-occurrence.md)

### 附件、视频和私有收件端

按[附件教程](attachments.md)绑定实际收件订阅，再选择 V1 固定目标或 V2 会话目录。普通聊天不需要这些权限。本人明确要求按[原生视频](wechat-video.md)展示时，在回传指令末尾使用 `【原生视频】`。文件提交状态未知时只查原件，不再发一次。

### Linux 常驻部署

包内提供 [API](../examples/dotbridge-api.service.example)、[Relay](../examples/dotbridge-relay.service.example)、[Peer](../examples/dotbridge-peer.service.example) 和[主动派发](../examples/dotbridge-proactive-dispatch.service.example) 的示例。先核对 `User`、`Group`、家目录、工作目录、`command -v node` 的实际路径，再由管理员将所需模板安装为 `/etc/systemd/system/` 下去掉 `.example` 后缀的同名文件。配置文件和私钥由普通运行用户保管。停止对应前台实例后再启动服务，避免重复运行。

```bash
# 安装并核对相应单元后，由管理员执行
sudo systemctl daemon-reload
sudo systemctl enable --now dotbridge-api.service
sudo systemctl enable --now dotbridge-relay.service
sudo systemctl enable --now dotbridge-peer.service
```

主动派发需要支持 `LoadCredential` 的系统级 systemd。仅当上一节配置完成，才另外运行 `sudo systemctl enable --now dotbridge-proactive-dispatch.service`。它验证服务名、`/system.slice`、非 root 的用户和组以及专用凭据投影，不能直接在交互终端代替启动。

## 升级与回退

1. 记录当前版本、实际进程目录、工具清单和在办状态，保留原目录、配置、配对和台账。先核清未答确认、在途任务、附件暂存、发送队列与提交未知项。
2. 校验完整包并解压到新的版本目录。已部署的机器不要重复执行 `init` 或扫码。按实际部署保留原路径与开关，新安装的默认关闭配置会停用普通收发。
3. 空闲窗口更新 API、Peer 和启用的其他组件，核实原授权及订阅，刷新接入端目录。长任务检查 `get_personal_tasks`、`get_personal_bridge_status`、`get_personal_workflow_status`。原主动发送的 `requestId,text` 仍可用。定时通知只在首次提交时取证，不补旧账。
4. 回退前先撤回新增调用参数，等在途操作结束，再切回上一版入口。保留当前台账，不回灌旧数据库或重放消息。文件回传还要核对[暂存与恢复](attachments.md)。以 GitHub 标签和包摘要核实版本，MCP 握手返回的是组件版本。

## 排查

| 现象 | 从哪里查 |
| --- | --- |
| 初始化提示已有目录 | 核对当前用户和原安装路径。保留旧密钥和配对，不删除已有记录。 |
| 无法配对 | 检查账号资格、网络、终端大小和目录权限。参见[扫码说明](pairing.md)。 |
| API 输出 `startup_failed` | 按默认布局部署时先运行 `node scripts/setup.mjs check`。核对配对、证书和独立凭据。`worker_bundle_hash_mismatch` 通常要检查源码字节及换行。 |
| HTTPS 返回 421 | 检查反代是否传递正确的 Host，是否使用 HTTPS 上游。 |
| MCP 返回 401 或 403 | 核对 OAuth 回调 URI、客户端授权和所需权限范围。 |
| `subscription_required` | 核实中继是否运行、签名挑战是否匹配和订阅是否过期。 |
| 微信无回复 | 核对 `mode=auto`、`repliesEnabled=true`、唯一 Peer 及本人确认开关。再查同一条消息的回调受理、回执与提交状态。 |
| 微信有时不回第一条 | 核对 `reply_provider` 和 `reply_report`。单段普通回复的空对象或空 `errmsg` 记为未知，不增加熔断计数。空 HTTP 响应体、传输异常和分段失败仍按原保护规则处理。 |
| 定时运行记录为空 | 先核对计划标识与准确时刻。历史可能不完整，不能从空结果推断未运行，也不要重发。 |

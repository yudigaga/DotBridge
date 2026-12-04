# 点桥 DotBridge

点桥把已绑定本人的微信 ClawBot 私聊接入 ChatGPT 小智。微信负责收发，小智根据已有项目权限选择工作区和原会话。

## 使用

- 普通私聊沿已认证的签名订阅交给小智，回复走同一私聊。
- 在消息开头使用 `#项目名 指令`，例如 `#示例项目 查一下进度`。项目名后加一个半角空格。小智核对唯一目标后再处理，名称有歧义时先澄清。
- 本人长回复只入队一次。Peer 按每片原文最多 1600 个 UTF‑8 字节顺序发送，单次入队的 `JSON.stringify(text)` 最多 6400 个 UTF‑8 字节。发送失败或结果不明时停止后续片。
- 主动发送需显式的 `personal:proactive` OAuth 授权，只能向当前绑定的本人私聊发文本。派发需要有效的同绑定私聊上下文。出现 `pending_confirmation` 时保留此次尝试，手机收件需单独确认。

## 本地验证

需要 Node.js 24.12 或以上，以及用于生成合成测试证书的 OpenSSL。包使用 Node.js 内建模块。

```sh
npm test
```

测试使用本地 TLS、临时 SQLite 和合成收发。可验证项目指令、引用、回执、防重、分段和主动派发逻辑。

## 自托管入口

| 服务 | 启动入口 |
| --- | --- |
| HTTPS API 和 MCP | `node runtime/main.mjs` |
| 签名回调中继 | `node relay/personal-run.js` |
| 本人普通收发 Peer | `node offline/ilink/peer-run.js service` |
| 独立主动派发 | `node offline/ilink/proactive-dispatch.mjs --dispatch-proactive` |

按 [examples](examples/) 准备独立 HTTPS 域名、有效证书、客户端实际 OAuth 回调和已核实的 OpenAI 回调源。API 使用 `/mcp`。示例的业务、中继和派发开关默认关闭。

API 和 Peer 依赖宿主已经通过受信流程建立的本人 iLink 配对。两端使用同一受保护配对目录，普通 Peer 只运行一个实例。这个源码包提供运行入口，首次配对由宿主的授权流程完成。

API 通过 `CREDENTIALS_DIRECTORY` 读取本机身份凭据和 TLS 文件。使用 systemd 私有凭据投影时，保留代码校验的 `dotbridge-api.service` 单元名。主动派发要求独立凭据及 `dotbridge-proactive-dispatch.service` 运行身份。API 的状态目录由服务用户独占。私有凭据和状态在目标宿主就地配置。

先确认 HTTPS、OAuth、本人绑定和签名租约，再启用普通收发。主动发送需及早核对明确授权、当前配对和有效上下文，按相同请求 ID 查询未确认结果。

当前源码基线为 `v21-legacy.1`。点桥源码采用 [MIT 许可证](LICENSE)。依赖许可见 [第三方声明](THIRD_PARTY_NOTICES.md)。

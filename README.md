# 点桥 DotBridge

点桥把已配对的微信 ClawBot 本人私聊接入 dot。微信负责收发，dot 根据已有项目权限选择工作区和会话。

## 在微信中使用

| 想做什么 | 在本人 ClawBot 私聊里发送 |
| --- | --- |
| 继续当前对话 | `请总结上一条回复` |
| 交给指定项目 | `#示例项目 查一下进度` |
| 手动触发指定项目 | `@dot #示例项目 查一下进度` |
| 针对微信引用提问 | 引用那条消息，再发送 `请解释这句话` |

项目名后用半角空格。项目名有歧义时，先确认 dot 应使用哪个项目。可识别的微信引用会单独交给 dot。

## 自托管与 MCP

[部署和接入教程](docs/setup.md)涵盖 iLink 配对前提、HTTPS、OAuth、MCP 订阅、微信收发和故障排查。

公开源码包含 MCP 服务、签名回调中继、微信 Peer 和可选主动派发。启动 API 后，在接入端填写自己的 `https://<域名>/mcp`。

| 组件 | 启动入口 |
| --- | --- |
| HTTPS API 和 MCP | `node runtime/main.mjs` |
| 签名回调中继 | `node relay/personal-run.js` |
| 本人微信收发 Peer | `node offline/ilink/peer-run.js service` |
| 可选主动派发 | `node offline/ilink/proactive-dispatch.mjs --dispatch-proactive` |

[全流程图](docs/flow.md)展示部署、签名事件与微信收发。

[附件与发图](docs/attachments.md)说明附件授权、图片回传和诊断日志。

## 本地验证

使用 Node.js 24.12 或以上和 OpenSSL，在源码目录运行 `npm test`。测试使用本地 TLS、临时 SQLite 和合成收发，覆盖 OAuth、订阅、回执、引用、防重、分段和主动派发。

点桥源码采用 [MIT 许可证](LICENSE)。依赖许可见[第三方声明](THIRD_PARTY_NOTICES.md)。

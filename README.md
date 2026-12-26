<p align="center">
  <img src="docs/assets/dotbridge.webp" width="100%" alt="点桥 DotBridge · 在微信里连接你的 Codex 工作区">
</p>

<p align="center">
  <a href="https://github.com/yudigaga/DotBridge/releases/latest"><strong>最新版本</strong></a> ·
  <a href="docs/setup.md"><strong>部署指南</strong></a> ·
  <a href="docs/attachments.md">附件交接</a> ·
  <a href="docs/task-resume.md">长任务</a> ·
  <a href="docs/flow.md">流程图</a>
</p>

**点桥（DotBridge）** 是连接微信 ClawBot 与 dot 的自托管 MCP 服务。你可以在已配对的本人私聊里查询项目进度、把附件交给指定的 Codex 会话，再从微信接收处理结果。

## 在微信中使用

例如，想让 Codex 排查一次应用闪退，可以先发一份日志和两张截图，再发一条指令。

> 把上面的 1 份日志和 2 张图片交给示例应用里的「启动排查」会话，帮我找出闪退原因。

启用 V2 交接后，dot 会从当前有权访问的工作区查找会话。新建会话可以直接用名字指定，遇到重名时会请你补充项目或会话信息。普通文件单件最大 **100 MiB**，支持自动续签和断点续传。整组文件通过 SHA-256 校验后，一次性交给目标会话。

| 场景 | 在微信私聊里发送 |
| --- | --- |
| 继续对话 | `请总结上一条回复` |
| 查看进度 | `#示例应用 查一下进度` |
| 手动触发 | `@dot #示例应用 查一下进度` |
| 追问某句话 | 引用消息，再发 `请解释这句话` |
| 交接单份文件 | 引用文件，再发 `把这份日志交给示例应用里的「启动排查」会话分析` |

把「示例应用」换成实际项目名。使用 `#项目名` 时，在名称后留一个半角空格。

启用[长任务接续](docs/task-resume.md)后，可以在委托时加上「每十分钟发一次进度」。即使当前对话轮次结束，dot 也能继续跟踪同一项任务，把进度和结果发回原私聊。

## 自托管与 MCP

1. **配对微信**　通过宿主的 iLink 授权流程完成本人 ClawBot 配对，准备 HTTPS 域名和证书。
2. **连接 dot**　启动 API 和签名回调中继，在接入端填写 `https://<域名>/mcp`，完成 OAuth 授权和事件订阅。
3. **验证收发**　启用收发并启动微信 Peer，用一条私聊消息验证原路回复。需要传文件时，继续配置[附件与发图](docs/attachments.md)。

[查看完整部署步骤](docs/setup.md) · [收发流程图](docs/flow.md) · [故障排查](docs/setup.md#排查)

<details>
<summary>查看各组件的启动入口</summary>

| 组件 | 启动入口 |
| --- | --- |
| HTTPS API 和 MCP | `node runtime/main.mjs` |
| 签名回调中继 | `node relay/personal-run.js` |
| 本人微信收发 Peer | `node offline/ilink/peer-run.js service` |
| 可选主动派发 | `node offline/ilink/proactive-dispatch.mjs --dispatch-proactive` |

</details>

## 本地验证

准备 Node.js 24.12 或以上版本和 OpenSSL，在源码目录运行以下命令。

```bash
npm ci
npm test
```

测试使用本地 TLS、临时 SQLite 和合成消息，覆盖 OAuth、签名订阅、微信引用、回执去重、分段续传和主动派发。

---

[更新记录](CHANGELOG.md) · [MIT 许可证](LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.md)

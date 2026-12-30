<p align="center">
  <img src="docs/assets/dotbridge.webp" width="100%" alt="点桥 DotBridge · 在微信里连接你的 Codex 工作区">
</p>

<p align="center">
  <a href="https://github.com/yudigaga/DotBridge/releases/latest"><strong>下载完整包</strong></a> ·
  <a href="docs/setup.md"><strong>从零部署</strong></a> ·
  <a href="docs/pairing.md">微信配对</a> ·
  <a href="docs/flow.md">流程图</a> ·
  <a href="docs/setup.md#排查">故障排查</a>
</p>

**点桥（DotBridge）** 把本人微信 ClawBot 私聊接到 dot 和已授权的 Codex 工作区。通过自托管 MCP 服务，你可以在手机上提问、把文件交给指定会话，或让进行中的任务把进度和结果发回原私聊。

## 第一次安装

在 [Releases](https://github.com/yudigaga/DotBridge/releases/latest) 下载 **`dotbridge-v23.0.0-full.zip` 和 `SHA256SUMS`**。完整包包含运行依赖、配置初始化、本人扫码、服务端、接收端、测试和教程。无需旧版或额外补丁，也无需在服务器上安装 npm 依赖。GitHub 自动生成的 `Source code` 供开发使用，需自行安装依赖。

准备 Linux 主机、Node.js 24.12 或以上、可用的微信 ClawBot 账号、HTTPS 域名和证书。接入端需支持远程 MCP、OAuth 和签名事件订阅。账户、域名、证书、项目访问权限和个人凭据由部署者提供。

```bash
sha256sum -c SHA256SUMS
unzip dotbridge-v23.0.0-full.zip -d dotbridge
cd dotbridge
sha256sum -c SHA256SUMS --quiet
```

接着按[部署教程](docs/setup.md)初始化、扫码和连接 dot。**升级已有部署时保留原配对与数据目录**，直接看[升级说明](docs/setup.md#升级与回退)。

## 一次微信委托

先发一段录屏，再引用它发消息。

> 请把这段录屏交给示例应用的「启动排查」会话，检查启动时为什么闪退。每十分钟发一次进度。

在已启用视频交接和长任务跟踪的部署中，点桥先登记这条请求。dot 核对唯一目标后，将原件交给该会话并跟踪对应执行轮。遇到同名目标会先请你补充信息。需要平台本人审批的操作仍在原入口处理。

```mermaid
flowchart LR
  A["本人微信"] --> B["微信 Peer"]
  B --> C["点桥 API"]
  C --> D["签名中继"]
  D --> E["dot"]
  E --> F["已授权的 Codex 会话"]
  F --> E
  E -->|"回复或任务结果"| C
  C -->|"原路回复"| B
  C -->|"已授权通知"| G["主动派发"]
  B --> A
  G --> A
```

[完整流程图](docs/flow.md)分别展示配对与订阅、普通消息、视频和文件、长任务、定时通知的处理路径。

## 在微信里怎么用

| 想做什么 | 可以这样说 | 需要开启 |
| --- | --- | --- |
| 查指定项目 | `#示例应用 查一下进度` | 普通收发与项目访问 |
| 手动触发 | `@dot #示例应用 查一下进度` | 普通收发 |
| 追问长回复 | 引用收到的中间一段，发送 `解释这段的第二点` | [分段引用](docs/wechat-text.md) |
| 查收发状态 | 发送 `点桥状态`，也可用语音问“现在有几个任务在跑？” | [状态查询](docs/owner-workflows.md)和相应授权，语音需要微信转写 |
| 把附件交给指定会话 | `把上面的 1 份日志和 2 张图片交给示例应用的启动排查会话` | [附件收件与交接](docs/attachments.md) |
| 按原生视频回传 | `把这次的演示.mp4 发给我【原生视频】` | [原生视频](docs/wechat-video.md)和文件回传授权 |
| 查任务及结果 | `刚才那项任务完成了吗？` | [长任务跟踪](docs/task-resume.md) |
| 找出消息慢在哪 | `刚才那条为什么等了很久？` | [消息时间线](docs/workflow-evidence.md) |
| 核对定时通知 | `今天北京时间 08:00 的早报运行了吗？微信通知提交了吗？` | [定时通知对账](docs/schedule-occurrence.md)和计划读取权限 |

项目名后留一个半角空格。V2 普通文件入站上限为 **100 MiB**，按 1 MiB 确认接收进度。引用只提供上下文。微信接口受理、任务完成和手机收到是三种不同的状态。

## 组件

| 入口 | 用途 |
| --- | --- |
| [HTTPS API](runtime/main.mjs) | OAuth、MCP、签名订阅及本地 SQLite 台账 |
| [Relay](relay/personal-run.js) | 向接入端投递已签名事件 |
| [微信 Peer](offline/ilink/peer-run.js) | 处理绑定私聊、输入提示和普通回复，同一配对只运行一个 |
| [主动派发](offline/ilink/proactive-dispatch.mjs) | 可选，用于长任务与已授权通知 |
| [Windows 私有接收端](host/wei/wei-native-ticket-host.mjs) | 可选，核验签票并将原件交给指定工作区 |

## 从源码开发

```bash
git clone --config core.autocrlf=false https://github.com/yudigaga/DotBridge.git
cd DotBridge
npm ci --ignore-scripts
npm run test:install
```

测试需要 OpenSSL。`npm test` 运行完整合成测试。源码校验依赖原始字节，保留 LF 换行。打包流程见[发布清单](docs/releasing.md)。

[更新记录](CHANGELOG.md) · [MIT 许可证](LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.md)

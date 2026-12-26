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

[长任务接续](docs/task-resume.md)说明如何让 dot 在当前运行结束后继续跟踪同一执行轮，并把进度和结果发回微信。

## 自托管与 MCP

[部署和接入教程](docs/setup.md)涵盖 iLink 配对前提、HTTPS、OAuth、MCP 订阅、微信收发和故障排查。

公开源码包含 MCP 服务、签名回调中继、微信 Peer 和可选主动派发。启动 API 后，在接入端填写自己的 `https://<域名>/mcp`。

| 组件 | 启动入口 |
| --- | --- |
| HTTPS API 和 MCP | `node runtime/main.mjs` |
| 签名回调中继 | `node relay/personal-run.js` |
| 本人微信收发 Peer | `node offline/ilink/peer-run.js service` |
| 可选主动派发 | `node offline/ilink/proactive-dispatch.mjs --dispatch-proactive` |

[附件与发图](docs/attachments.md)说明附件授权、图片回传和诊断日志。

## 全流程

```mermaid
flowchart TD
  subgraph setup[部署与接入]
    direction LR
    pair[宿主完成 iLink 本人配对] --> api[启动 HTTPS API 和 Relay]
    api --> signin[dot 连接 MCP 并完成 OAuth 授权]
    signin --> subscription[签名订阅通过并启用普通收发]
  end

  subgraph inbound[微信事件进入 dot]
    direction TB
    wechat([本人微信私聊]) --> peer[唯一微信 Peer 接收消息]
    peer --> check{配对、接收规则及订阅有效？}
    check -->|否| refused([按原因停止接收])
    check -->|文字和引用| signed[API 签名事件<br/>Relay 投递到 dot]
    check -->|已授权附件| original[从微信 CDN 取件<br/>解密、校验并私有暂存]
    original -->|事件附附件引用| signed
    signed --> task{dot 按本次事件分流}
  end
  subscription -.->|就绪后启动| peer

  subgraph replies[普通回复与附件处理]
    direction TB
    text[文字和项目任务<br/>按请求转交获准项目会话] --> textAck[登记事件回执]
    textAck --> queue[文字原路回复入队<br/>Peer 领出并按需分段发送]
    attachment[按事件及附件引用授权读取<br/>分块核验长度与 SHA-256] --> project[dot 处理原件<br/>按需交获准的项目宿主读取]
  end
  task -->|普通文字或项目请求| text
  task -->|微信发来附件| attachment
  textAck -->|明确委托的长任务| track[登记项目和原会话<br/>确认对应的执行轮]
  track --> due[独立签名事件提醒 dot 检查到期任务]
  due --> report[核对同一执行轮<br/>生成进度或最终结果]
  report --> permit

  subgraph native[图片和文件原生回传]
    direction TB
    ack[登记当前事件的一次回执] --> reserve{首次单件预约成功？}
    reserve -->|否| stopped([停止本次附件发送])
    reserve -->|是| generate[生成或取得本轮授权原件]
    generate --> stage[按同一事件分块暂存<br/>核对原件长度与 SHA-256]
    stage --> submit[提交一次，由唯一 Peer 复核绑定并领取]
    submit --> cdn[加密上传微信 CDN<br/>记录 socket 就绪、本地写入、响应头]
    cdn -->|上传成功| send[调用微信发送接口<br/>原生 IMAGE 或 FILE]
    cdn -->|上传失败| stopped
    send -->|已提交| result[点桥记录 submitted]
    send -->|结果未确认| unknown([保留记录以防重发])
  end
  task -->|明确要求回传图片或文件| ack
  project -.->|同轮另有明确回传要求| ack

  subgraph proactive[可选的主动文字]
    direction TB
    schedule[定时任务或明确发送请求] --> permit[独立主动发送授权<br/>请求编号入队]
    permit --> dispatch[独立派发进程复核授权<br/>匹配当前本人私聊上下文]
  end
  queue --> phone([微信手机端查看消息])
  result --> phone
  dispatch --> phone

  classDef setupNode fill:#eef2ff,stroke:#6366a9,color:#1f2344
  classDef decision fill:#fff5dc,stroke:#a97318,color:#392700
  classDef dataNode fill:#edf8f6,stroke:#377a72,color:#123b37
  classDef terminal fill:#f1f6fd,stroke:#4f709e,color:#243857
  classDef halted fill:#fff0ef,stroke:#ad5752,color:#592c2a
  class pair,api,signin,subscription setupNode
  class check,task,reserve decision
  class original,stage,cdn,attachment dataNode
  class wechat,phone,result terminal
  class refused,stopped,unknown halted
```

[流程图说明](docs/flow.md)

## 本地验证

使用 Node.js 24.12 或以上和 OpenSSL，在源码目录先运行 `npm ci` 安装依赖，再运行 `npm test`。测试使用本地 TLS、临时 SQLite 和合成收发，覆盖 OAuth、订阅、回执、引用、防重、分段和主动派发。

点桥源码采用 [MIT 许可证](LICENSE)。依赖许可见[第三方声明](THIRD_PARTY_NOTICES.md)。

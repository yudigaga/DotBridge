# 点桥工作流程

[部署](#1-首次接入) · [收发](#2-文字语音和引用) · [附件](#3-收件与回传) · [长任务](#4-长任务与确认) · [定时通知](#5-定时通知对账)

## 1. 首次接入

初始化只在新机器上执行一次。先验证服务可达和签名订阅，再打开收发，能将证书、OAuth、回调和微信连接的问题分开定位。

```mermaid
flowchart TD
  pkg["完整包校验通过"] --> init["生成私有目录、配置和独立密钥"]
  init --> pair["本人扫码并在手机、终端确认"]
  pair --> tls["证书与配对检查"]
  tls --> api["API 关闭收发启动"]
  api --> discovery{"公网 HTTPS 发现正常？"}
  discovery -->|否| fix["核对证书、Host 与反向代理"]
  fix --> discovery
  discovery -->|是| relay["启动签名中继"]
  relay --> oauth["dot 连接 MCP 并由本人授权"]
  oauth --> signed{"来信订阅已通过挑战且有效？"}
  signed -->|否| verify["核对回调来源、签名与续期"]
  verify --> signed
  signed -->|是| live["开启 API 收发并设置 auto"]
  live --> peer["启动唯一微信 Peer"]
  peer --> check["本人私聊验证首条消息"]
```

[从零部署](setup.md) · [首次扫码](pairing.md)

## 2. 文字、语音和引用

```mermaid
flowchart TD
  msg["微信私聊"] --> guard{"配对、来源和接收条件有效？"}
  guard -->|否| reject["停止处理"]
  guard -->|是| kind{"消息类型"}
  kind -->|语音| voice["Peer 仅识别转写中的白名单问题"]
  voice --> auth{"已启用只读查询且授权有效？"}
  auth -->|否| reject
  auth -->|是| local["API 返回状态、在办数量或改用文字的提示"]
  kind -->|文字| quote["核对引用编号和有效期"]
  quote --> ingress["API 受理，Relay 投递签名事件"]
  ingress --> receipt["dot 登记一次回执"]
  receipt --> route{"本次外层指令"}
  route -->|普通问题| reply["使用本次普通回复额度"]
  route -->|长任务| watch["核对委托与跟踪目标"]
  route -->|交接或发件| file["按原件和授权分别处理"]
  local --> out["普通回复排队"]
  reply --> out
  out --> split["Peer 按段落和长度顺序发送"]
  split --> outcome{"接口结果明确？"}
  outcome -->|是| record["记录结果和可核实的分段编号"]
  outcome -->|否| hold["暂停后续片段，保留原请求"]
```

输入状态只反映当前处理活动。引用匹配失败时，自动模式仍可处理本人新写的普通正文，但不能根据引用猜测文件或批准操作。语音不转交项目。详见[文字与语音](wechat-text.md)。

## 3. 收件与回传

**微信发来原件**

```mermaid
flowchart TD
  incoming["图片、文件或原生视频"] --> check["唯一 Peer 核实配对和附件权限"]
  check --> save["从微信 CDN 取件，校验后私有暂存"]
  save --> ref["签名事件附带原件引用"]
  ref --> text["收到本人新的文字交件指令并登记回执"]
  text --> unique{"原件和目标是否唯一？"}
  unique -->|否| clarify["在微信澄清，保留原件选择边界"]
  unique -->|是| sign["按原事件和已授权目标签发短票"]
  sign --> chunk["私有接收端按已确认偏移收件"]
  chunk --> done{"整组长度和摘要一致？"}
  done -->|中断| prior["查原进度，在有效授权内续传"]
  prior --> chunk
  done -->|不符| block["停止交件"]
  done -->|一致| send["复核目标会话，委托一次"]
```

**本人要求回传**

```mermaid
flowchart TD
  event["新的签名指令，沿用本次回执"] --> reserve["按事件预约唯一发件"]
  reserve --> source["获取获准原件，登记长度和 SHA-256"]
  source --> parts["分块暂存"]
  parts --> result{"已确认状态"}
  result -->|上传中断| offset["查原上传进度和 nextOffset"]
  offset -->|仍在接收| parts
  offset -->|已完整暂存且未提交| submit
  result -->|完整暂存且未提交| submit["提交一次，Peer 再核授权和原件"]
  result -->|已拒绝或过期| stop["终止本次请求"]
  submit --> kind["按指令发送图片、文件或原生视频"]
  kind --> known{"提供方是否明确受理？"}
  known -->|已受理| accepted["记录接口受理，手机另验"]
  known -->|明确拒绝| stop
  known -->|无法确定| pending["保留原请求，禁止换号重发"]
```

[附件交接与续传](attachments.md) · [原生视频](wechat-video.md)

## 4. 长任务与确认

```mermaid
flowchart TD
  ask["已验签的新请求和唯一回执"] --> decision{"是否需要本人澄清或确认？"}
  decision -->|是| question["给出目标、编号和截止时间"]
  question --> match{"新的本人回复与有效编号匹配？"}
  match -->|取消或失效| halt["停止，不执行"]
  match -->|确认| registered["核实唯一项目与原会话"]
  decision -->|否| registered
  registered --> watch["登记一次跟踪，使用唯一标记委托"]
  watch --> bind["核实并绑定实际执行轮"]
  bind --> due["独立到期事件按任务领取一次"]
  due --> state{"核对绑定轮"}
  state -->|等待平台审批| approval["告知入口和原因，由本人在原入口处理"]
  approval --> due
  state -->|仍在运行| progress["首次开始或已到约定汇报时间"]
  progress --> due
  progress --> notify["独立主动通知队列"]
  state -->|终态已核实| finish["结单一次，取消未领取的旧提醒"]
  finish --> notify
  notify --> deliver["主动派发复核绑定与上下文，向原私聊提交"]
```

明确的耗时委托可以在首次回执中确认接单。会话未绑定时，只查原委托标记，不能重复委托。聊天确认不代替平台原生审批。[长任务接入](task-resume.md) · [消息时间线](workflow-evidence.md)

## 5. 定时通知对账

```mermaid
flowchart TD
  allowed["获准计划本次决定发通知"] --> first{"能确认尚未提交？"}
  first -->|不能| lookup["只查原请求号"]
  first -->|能| id{"有确切原生运行编号？"}
  id -->|有| run["计划 ID 和 runId"]
  id -->|无| origin{"有可信的本次自然触发？"}
  origin -->|有| occurrence["计划 ID 和准确的 scheduledFor"]
  origin -->|缺少关联信息| legacy["保留原两参，不创建关联"]
  origin -->|来源矛盾或回放| blocked["停止本次提交"]
  run --> enqueue["以原 requestId 首次入队"]
  occurrence --> enqueue
  legacy --> enqueue
  enqueue --> report["按原请求号查询通知状态"]
  lookup --> report
  report --> explain["分别说明平台记录、接口提交和手机实收"]
```

当次触发与通知的关联不能单独证明平台已经完成任务。查不到历史记录时保留未知，不补绑或重发。[定时通知对账](schedule-occurrence.md)

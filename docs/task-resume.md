# 微信长任务接续

长任务登记会关联本次微信指令、目标项目和原会话。dot 查到实际执行轮后再绑定该轮。当前运行结束时，点桥可通过单独的签名事件提醒 dot 继续检查，并把进度或结果主动发回同一绑定微信。

## 接入

1. 完成[普通收发和主动派发](setup.md)。在 API 上设 `DOTBRIDGE_EVENT_AUTHORIZATION=1`，使用已核实的当前绑定指纹。MCP 账户应有 `personal:subscribe`、`personal:reply`、`personal:proactive`。
2. 刷新 MCP 目录，确认 `track_personal_task` 和 `dotbridge.personal_task.due` 可用。用原来信订阅的同一份 OAuth 授权，为检查事件单独创建任务，参数为 `{}`。原来信任务继续订阅 `dotbridge.personal_message.created`。如果原授权缺少所需范围，先按[接入教程](setup.md)更新授权并恢复来信订阅。
3. 在两个任务中明确允许读取的项目和会话。到期检查任务只跟踪已登记的执行轮。执行操作继续用原项目权限和审批方式。

## 处理原消息和跟进

1. 对新的签名来信调用 `record_personal_receipt`。耗时委托先通过 `queue_personal_reply` 回一条收到确认，再核实唯一的目标项目和会话。
2. 用 `track_personal_task` 的 `open` 登记来信的 `eventId`、`outerDigest`、`projectId`、`threadId` 和 `reportEveryMinutes`。`outerDigest` 是事件 ID、换行符和原签名外层正文连接后的 UTF-8 SHA-256。汇报间隔最短为五分钟，`0` 表示只报开始和最终结果。周期报告受平台调度影响。
3. 当返回 `created=true` 时，将返回的 `marker` 随授权请求交给目标会话一次。查验原生委托记录中的标记并取得精确的 `turnId`，再用 `bind` 绑定。同一事件再次登记会返回原跟踪记录。
4. 处理新的微信追问时，用该来信的 `eventId` 和 `outerDigest` 调用 `list`。有多项匹配时请用户指明。用 `schedule` 修改选中任务的间隔，传入该条新签名消息的两个字段。

## 处理到期事件

每次事件包含 `watchId`、`wakeId` 和可能存在的 `additionalWatchIds`。用同一个 `wakeId` 对每项调用一次 `claim`。成功领取后，只核查登记的项目、会话、委托标记和执行轮。还没有绑定时，只有在原会话中能匹配到对应的原生委托，才调用 `bind`。到期事件期间禁止执行或重派原委托。

确认已运行时，用 `progress` 的 `phase: "started"` 回报。到 `nextReportAt` 后才发周期进度，使用 `phase: "progress"`。成功、失败、中断、受阻或取消时调用 `finish`，把核实到的结果发回微信并结束跟踪。若尚未派发，可用 `turnId: null` 报受阻、失败或取消。

用 `get_personal_proactive_status` 按同一 `requestId` 查消息状态。手机显示以微信实收为准，结果不明时保留原请求。验收时使用一条新发的只读项目任务，确认收到回执、独立任务能接续同一轮并只收到一条最终结果。停用时先停止新登记，等在办任务和反馈处理完，再取消独立检查事件的订阅。

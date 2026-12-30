# 微信长任务接续

长任务登记会关联本次微信指令、目标项目和原会话。dot 查到实际执行轮后再绑定该轮。当前运行结束时，点桥可通过单独的签名事件提醒 dot 继续检查，并把进度或结果主动发回同一绑定微信。

## 从普通问答开通长任务

例如，在本人微信发送“请把核对版本的任务交给示例应用的发布检查会话，每十分钟告诉我进度，结束后发一份结果”。点桥负责登记、签名回调和通知。dot 端需能识别项目和会话、按原权限发起一次委托，并在后续回调中查询该会话的执行轮。项目、云端任务和审批权限由接入端提供，安装源码包不会自动开通。

| 位置 | 启用前核对 |
| --- | --- |
| API | `DOTBRIDGE_ALLOW_BUSINESS=1`、`DOTBRIDGE_ALLOW_PROACTIVE=1`、`DOTBRIDGE_EVENT_AUTHORIZATION=1`，以及核实过的 `DOTBRIDGE_PROACTIVE_BINDING_FINGERPRINT` 和独立的 `proactive-dispatch-key`。 |
| 本人私聊 | 普通收发为 `auto`、`repliesEnabled=true`，来信订阅有效。唯一 Peer 已启用 `DOTBRIDGE_PEER_CONTEXT_CACHE=1`。 |
| 主动派发 | 独立派发单元已就绪，有新鲜的同一绑定私聊上下文。普通回复成功只验证了原路回复。 |
| dot | 使用同一 OAuth 授权的来信和到期检查任务，可以在后续运行中读到原生委托标记和对应的执行轮。 |

1. 按[自托管教程](setup.md)完成普通收发与主动派发。确认同一次授权同时包含 `personal:subscribe`、`personal:reply` 和 `personal:proactive`。如果需重新授权，先核实原有在途任务，完成授权后在该连接恢复来信订阅。
2. 刷新原连接。`tools/list` 应能看到 `track_personal_task`、`get_personal_tasks`、`get_personal_bridge_status` 和 `get_personal_workflow_status`。`events/list` 应能看到 `dotbridge.personal_message.created` 和 `dotbridge.personal_task.due`。
3. 原来信任务保留第一个事件。另建一个事件驱动的检查任务，通过 `events/subscribe` 订阅 `dotbridge.personal_task.due`。其 `arguments` 为空对象 `{}`，投递方式为 `webhook`。由接入端提供自己的签名密钥和符合已配置回调来源的 HTTPS 地址，处理签名挑战。到期检查任务复用原项目授权，不创建第二个来信订阅或每个项目各一套轮询。
4. 两条订阅分别在各自的 `refreshBefore` 之前续订。到期检查的单次订阅有效期最多一小时。每次只核对已授权项目及会话。运行平台的原生审批由本人在对应入口处理。

如果只看到普通回复工具，先核对 API 已加载的开关、绑定指纹、独立派发凭据以及 OAuth 授权范围。若工具可见但登记失败，再检查原来信和到期检查是否属于同一有效授权、配对及订阅。微信查询示例见[任务与收发状态](owner-workflows.md)。

## 处理原消息和跟进

1. 对新的签名来信先调用 `record_personal_receipt`。普通问答直接按已有授权处理，用 `queue_personal_reply` 回答。明确的耗时委托可以在首次回执中传 `acknowledgeTask: true`，同一次调用登记回执并排队回复“收到，正在核实你的请求。”。查看 `replyState`，同一事件只用一次普通回复。确认唯一的目标项目和会话后再派发。
2. 用 `track_personal_task` 的 `open` 登记来信的 `eventId`、`outerDigest`、`projectId`、`threadId` 和 `reportEveryMinutes`。`outerDigest` 是事件 ID、一个 LF 换行和原签名外层正文连接后的 UTF-8 SHA-256，不含引用。汇报间隔为 5 至 1440 的整数，单位为分钟。`0` 关闭周期汇报，仍保留开始、真实审批及最终结果通知。周期报告受平台调度影响。
3. 当返回 `created=true` 时，将返回的 `marker` 随授权请求交给目标会话一次。查验原生委托记录中的标记并取得精确的 `turnId`，再用 `bind` 绑定。同一事件再次登记会返回原跟踪记录。
4. 处理新的微信进度追问时，用该来信的 `eventId` 和 `outerDigest` 调用只读工具 `get_personal_tasks`，可附已核实的 `projectId`。返回在办任务 `active` 和最多五项近期执行结果 `recent`，按实际结束时间排序。原记录缺少时间时 `finishedAt` 为 null。记录最多保留到原来信入站后 24 小时。多个项目或会话匹配时请本人指明，再核对原生执行轮。只有当前原生审批记录能证明仍在等待审批。
5. 本人可用一条新消息要求“把这一项改为每 20 分钟汇报”或“取消这一项的定期进度”。确认唯一目标后，用 `schedule` 传 `watchId`、新来信的 `eventId` 和 `outerDigest`、新的 `reportEveryMinutes`。停止周期汇报时填 `0`。这只改变当前跟踪的汇报频率，不会中止原项目任务。

回执可能早于签名回调受理。收到 `callback_pending` 时，在原有效期内等回调完成后核对同一请求。只有明确返回 `created=true` 时才派发。已经登记的任务沿原标记查原会话。

## 微信内确认

目标有歧义时，先在微信问清缺少的项目或会话。已有授权且指令明确时直接处理。只有原项目委托确实需要聊天确认，且原动作、目标和权限范围都有可信记录时，才使用以下流程。

1. 对原事件只登记回执。调用 `track_personal_task` 的 `ask`，传 `open` 的参数、`scopeDigest` 和说明动作与目标的问句 `text`。点桥追加北京时间截止时刻和编号，沿用原事件五分钟窗口。本人按提示直接回复，例如“确认 128”或“取消确认 128”。同一绑定最多保留一个待确认委托。询问占用原事件唯一的普通回复，待确认期间不派发，也不触发到期检查。
2. 调用方按固定编码对完整原动作、原生宿主、项目、会话和获准范围计算 UTF-8 SHA-256，作为 `scopeDigest`。点桥只保存摘要和跟踪元数据。核对时从原始可信记录重算，缺少记录时在微信请本人明确动作和目标。
3. 仅接受问题提交之后、原事件有效期内的新签名外层正文。对确认或取消消息只登记回执，随后调用 `track_personal_task` 的 `list`。有唯一 `confirmation` 时，复核编号、原授权、目标和摘要。按 `decision` 调用 `confirm` 或 `cancel`，传新事件的 `eventId`、`outerDigest`、原 `watchId` 和重算的 `scopeDigest`。确认后沿用同一标记，只有首次 `created=true` 才派发。取消时直接以本次普通回复告知结果。
4. 收到 `unmatchedDecision` 或 `decisionHandled` 时停止处理该条回复，点桥已处理普通回复额度。询问发送结果未知时，`question_unknown` 终止该项并释放名额。旧编号、无编号、引用及过期回复均不能启动委托。本人可重新发起完整指令。

## 处理到期事件

每次事件包含 `watchId`、`wakeId` 和可能存在的 `additionalWatchIds`。先验签，再用同一个 `wakeId` 对每项调用一次 `claim`。成功领取后，只核查登记的项目、会话、委托标记和执行轮。还没有绑定时，只有在原会话中能匹配到对应的原生委托，才调用 `bind`。到期事件期间禁止执行或重派原委托。

| `track_personal_task` 的 `action` | 携带的字段 |
| --- | --- |
| `claim` | 单个 `watchId` 和该次 `wakeId` |
| `status` | `watchId`，用于查询原跟踪，不另行领取 |
| `bind` | `watchId, turnId` |
| `progress` | `watchId, turnId, phase, text`，仅审批阶段另传 `approvalRef` |
| `finish` | `watchId, turnId, status, text` |

确认已运行时，用 `progress` 的 `phase: "started"` 回报。到 `nextReportAt` 后才发周期进度，使用 `phase: "progress"`。已绑定轮次出现真实的原生审批请求时，以 `phase: "awaiting_approval"` 和稳定审批条目 ID 的 UTF-8 SHA-256 作为 `approvalRef`，说明动作、原因和本人操作入口。每个条目只通知一次。本人在原入口处理后继续核对同一轮。

成功、失败、中断、确定无法继续或取消时调用 `finish`，对应的 `status` 依次为 `completed`、`failed`、`interrupted`、`blocked`、`cancelled`。`blocked` 会结束跟踪，等待审批时保留原跟踪。若尚未派发，可用 `turnId: null` 报受阻、失败或取消。进度和最终结果的 `text` 最多 4096 个 UTF-8 字节。结束时同一任务尚在排队的进度和审批提醒会取消，已领取的消息可能仍在途中。结果中的 `delivery` 表示通知进度。

## 检查与停用

- 经本人同意后，先用一条新的只读委托验证回执和唯一绑定。核对独立检查任务能在后续运行中接续原轮，最终只收到一份结果。
- 若通知未出现，按原 `requestId` 调用 `get_personal_proactive_status`。`submitted` 表示微信接口受理，手机实收单独确认。结果未知时保留原请求。还可以通过[消息时间线](workflow-evidence.md)定位最后一个已记录的处理阶段。
- 定时计划与长任务检查是两类不同的事件。定时通知的执行记录、自然触发和提交凭证见[定时通知对账](schedule-occurrence.md)。
- 停用时先停止新登记，核清在办任务、待确认请求和未完成的反馈，再取消独立到期检查订阅。保留原来信订阅和台账。

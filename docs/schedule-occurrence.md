# 定时任务与微信通知对账

在已有主动发送授权下，调用方可以在首次提交通知时保存对应的计划和执行依据。接入前请先核对[主动派发与订阅](setup.md)及当前连接的工具参数。

## 能证明什么

| 证据 | 能回答 | 不能据此判定 |
| --- | --- | --- |
| 官方运行记录 | 同一计划下的原生运行编号及明确提供的状态 | 空历史不能当作没运行 |
| 官方最新结果 | `run_id` 和准确的 `scheduled_for` 对应时可定位一次运行 | 仅有结果编号或完成时间不能推定任务成功 |
| 触发实例 | 原授权调用方在首次提交时，记录了对应计划、精确计划时刻和该条通知的关联 | 不能代替平台运行编号或证明运行成功 |
| `submitted` | 提供方接口受理 | 手机实收、用户已读或平台终态 |

## 运行端

优先使用已核实的原生运行编号。缺失时由获授权的定时执行宿主直接从本轮真实 `automationTriggered` 系统通知读取计划信息和 `scheduledFor`。应将原始通知与当前计划的官方身份核对。标题、聊天转述、历史通知、手工运行、临近的时间、开始时间、会话编号、随机值和接收消息均不能作触发凭据。

[调用方模块](../host/dot/scheduled-run.mjs)的 `prepareCurrentNotification(readCurrentTrigger, tools, job)` 只构造一次调用参数。`tools` 来自当前已授权连接的实际工具目录。`job` 由原获准发送流程提供 `scheduleId, requestId, text`。这里不得改变既有请求号。`readCurrentTrigger` 是宿主内部的可信读取函数，不能从聊天或外部参数注入。它必须核实本轮确属自然触发，并且是同一任务，随后仅投影以下字段。无法证明时返回空，不产生新的发送动作。

| 字段 | 来源与含义 |
| --- | --- |
| `type` | 宿主确认的当前系统通知类型 `automationTriggered` |
| `id` | 必须已核实为当前计划 ID，且与获准的 `scheduleId` 完全相等。若平台另给了通知 ID，不能把它当作计划或运行 ID |
| `scheduledFor` | 官方计划时刻，必须包含秒、时区，保留最多 9 位小数。等价 UTC 与时区偏移归为同一瞬间。拒绝未来时刻或已相隔 24 小时的旧触发，查询无此限制 |
| `runId` | 仅在平台明确提供同次运行的原生编号时填写。不要填通知 ID、请求号、时间或生成的编号 |

三个发送组合互斥，选择发生在第一次调用前。

1. `requestId, text, scheduleId, runId`。有准确原生编号且工具支持时优先使用。
2. `requestId, text, scheduleId, scheduledFor`。仅限已核实的本次自然触发、没有原生编号且当前工具支持新参数。
3. `requestId, text`。已有合法发送但缺少可靠编号，或工具仍是旧版时，按原任务约定保留已有的唯一发送流程。不能确定是否已提交时不得发送。

触发实例使用独立的键空间和现有台账。授权、绑定、计划及精确时刻共同隔离。同一实例不能改请求号，同一请求号不能换计划、时刻、内容或证据类型。没有迁表，没有新增正文副本。写通知与写关联共用原事务。任一提交出现异常、超时或结果未知时，只查原请求号，不能改参、换号或补发。旧两参记录不能补关联。

**信任边界**　服务端可以校验 OAuth 授权、绑定、参数、时间和唯一性，无法从普通 MCP 参数独立验证平台原始触发通知。`source=authorized_caller` 表示证据由授权调用方提供。只有能隔离真实系统事件的宿主才能选用触发实例分支。若运行时无法证明本次自然触发，不得开放该分支。新增入口不赋予任何发送权限。

## 微信只读查询

只处理本人新的已验签来信，沿用已登记回执、原 `eventId`、本次 `outerDigest`、双订阅和同一授权。按唯一计划及精确时刻读取 `automations_peek(jawbone_id, include_recent_runs=true)`。平台的 `last_run`、`run_history.runs` 与可用的 `latest_result.run_id` 应分别核对。同一编号记录冲突、同一时刻多条候选或授权不可见时停止。禁止按标题、最近一次或时间差猜测。

- 有唯一运行证据时，先按原 `kind=schedule`、`scheduleId,runId,platformState` 查询。只承认实际返回的运行状态。
- 没有原生运行映射、计划和精确时刻明确且工具支持时，使用 `kind=occurrence`，另传 `scheduleId,scheduledFor`。不得携带 `runId,platformState,requestId,sourceEventId`。按任务时区确认原计划时刻，不得用实际启动时刻代替。
- `evidence=trigger_occurrence` 只在查到首次提交的对应关系时返回。`notification.status` 和 `recordedAt` 来自原通知台账，`platformReported` 和 `phoneReceipt` 保持 `unknown`。晚到的平台记录不得反向补写原发送。无匹配时报告“未找到可证明的关联”。若已有可信的原请求号，可独立说明该请求的状态，不把两者合并成已对账。
- 调用方可用 `reconcileScheduledRun(callTool, selector, source, tools)`。传入同一原连接的工具目录，旧目录不会发起新分支查询。只读查询不会排队、补发或重建计划。

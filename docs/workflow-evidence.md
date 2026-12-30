# 查一条来信、一次定时运行

以下流程使用现有本人来信和到期检查授权。工具只在满足原任务权限条件时可见。由 dot 处理新的已验签外层指令，先登记一次普通回执。已有任务查询和状态查询仍保留。

## 消息去了哪里

本人问“刚才那条为什么等了很久”时，dot 以新问题的 `eventId` 和 `outerDigest` 调用 `get_personal_workflow_status`，`kind` 取 `message`。默认定位同一授权、订阅、配对下的前一条已记录文字。只有原来信可准确匹配时才传 `sourceEventId` 指定更早一条。多项有歧义时在微信核对目标。原消息是编号确认时，需要查发起委托的那条原事件才能看到执行轮。

- `timestamps` 是各阶段 Unix 毫秒时间，`elapsedMs` 是距原消息时间的毫秒数。跨设备时钟不一致时负数显示为空。回执可能先于回调 HTTP 完成，不要按固定顺序相减。
- `accepted` 为点桥入站，`callback` 为回调处置，`receipt` 为首次回执，`reply` 为普通回复处置，`registered` 为任务登记。`bound` 表示已绑定执行轮，`started` 和 `progress` 分别是开始与最近一次进度记录。`finished` 为任务终态，`notification` 为主动通知结果登记时间。
- 未观测到的阶段用空值表示。`matched=false` 时不能从服务活跃、全站计数或相似正文推断结果。普通回复、任务、主动通知分别报告。`submitted` 只说明接口受理。`pending_confirmation` 或 `unknown` 均保留原请求，禁止补发。
- 时间记录随原事件清除，最长 24 小时。跟踪表不保存微信正文、附件内容、令牌和审批内容。已过期记录不回填。

## 今天的早报运行了吗

先确认唯一计划、日期、时区和准确的计划时刻。用获准的运行记录查询区分以下情况。

1. 有可核实的原生运行编号时，用 `kind=schedule` 和对应的 `scheduleId,runId,platformState` 查原通知。仅采用平台明确提供的状态。
2. 没有原生编号时，如果授权调用方在首次提交时登记了可信的自然触发，可用 `kind=occurrence` 和 `scheduleId,scheduledFor` 核对。触发关联只说明这条通知对应某次计划触发，不能据此推断平台执行成功。
3. 找不到唯一关联时保留未知。已知原请求号时仍可单独查询该通知的状态。不要补绑、换号或重发。

[定时记录适配器](../host/dot/scheduled-run.mjs)提供 `reconcileScheduledRun(callTool, selector, source, tools)`。`source` 包含本次新问题的 `eventId` 和 `outerDigest`，`tools` 是实际连接的工具清单。首次提交的参数、时间约束和证据边界见[定时任务与微信通知对账](schedule-occurrence.md)。

# 附件与发图

先按[自托管与 MCP 接入](setup.md)确认本人配对、签名订阅、原路文字回复与 Peer 就绪。添置附件能力需要 dot 接收真实签名事件，以及获准的文件读取或生成能力。

## 配置和授权

API 与唯一微信 Peer 使用同一个附件目录，环境变量为 `DOTBRIDGE_ATTACHMENT_GRAY_DIR`。使用由两个进程的同一运行用户持有的私有绝对路径，在 Linux 上设置为 `0700`。示例环境默认不开附件发送。

绑定本人开启附件收件时，在附件目录中配置 `owner-files.json`，由运行用户持有，Linux 文件模式为 `0600`。只写 `startsAt`、`subscriptionId` 和 `bindingKey` 三个字段。`startsAt` 使用启用时的 Unix 毫秒时间，`subscriptionId` 和 `bindingKey` 必须取自本机已经核验的当前订阅和当前配对。撤下该文件可以关闭常规附件收件。

开启经过本人授权的原生回传时，在 API 和 Peer 上配置 `DOTBRIDGE_SELECTED_RESULT_UPLOAD=1` 与 `DOTBRIDGE_SELECTED_RESULT_SUBMIT=1`，并在 API 上配置 `DOTBRIDGE_EVENT_AUTHORIZATION=1`。先确认 MCP 的工具目录显示回执、预约、开始上传、分块和提交。只有点桥实际接收的当前本人签名事件可以授权这次回传。

## 发送流程

1. 对当前签名事件调用 `record_personal_receipt`。回执成功后才调用 `reserve_personal_attachment_result`。
2. 预约、上传和提交使用同一个 `eventId`。`outerDigest` 是 `eventId`、换行符和当次外层正文连接后的 UTF-8 SHA-256。正文使用签名事件中实际收到的值。
3. 首次预约成功后获取或生成被请求的原件。用 `begin_personal_attachment_upload` 提供文件名、字节数和 SHA-256，再按工具返回的要求用 `upload_personal_attachment_chunk` 顺序上传。上传授权留在传输流程中。
4. 暂存完整后调用一次 `submit_personal_attachment`。提交的目标由点桥按当前绑定决定。`submitted` 表示已提交给微信接口，手机显示需要在微信侧确认。提交结果不明时保留原回执。

原生图片使用 PNG 或 JPEG。部署自己的项目工作流时，请自行接入经过授权的原件读取或生成过程。

普通文件最多 100 MiB，PNG 和 JPEG 内联图片最多 8 MiB。上传窗口仍以服务端返回的授权期限为准。普通文件暂时无法上传至 CDN 时，点桥最多尝试三次，每次使用新的上传地址。微信发送接口明确限流拒收或请求确定尚未发出时，可以用同一条消息标识再试一次。发送结果不明时保留原状态供查询。

如需回传 APK，在 Peer 上配置 `DOTBRIDGE_SELECTED_APK_JAVA`、`DOTBRIDGE_SELECTED_APK_VERIFIER` 和 `DOTBRIDGE_SELECTED_APK_CERT_SHA256`。使用本机 Java、Android SDK 的 APK 验签工具，以及受信签名证书的 SHA-256 指纹。可通过 `DOTBRIDGE_SELECTED_APK_ADDITIONAL_CERT_SHA256S` 配置多个受信指纹，以逗号分隔。发送前会检查 APK v2 或 v3 签名。

## 查看日志

API 的 `dotbridge.personal_receipt` 记录首次回执或拒绝原因。Peer 的 `attachment_cdn_upload` 会记录 `upload_socket_ready`、`upload_body_queued`、`upload_response_headers`。本地写入只说明请求体已交给本地 socket。收到响应头后可读取 HTTP 状态码，图片最终提交结果在 `attachment_submit` 中查看。

Linux 上可通过 `/usr/bin/ss` 补充本次连接的 TCP 进度。工具不可用时，其余日志和传输流程照常工作。

日志使用脱敏关联值，排障时无需复制签名上传地址、正文、配对或授权数据。

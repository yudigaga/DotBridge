const headerLimit = 512;
const unsafeSuffix = /[?&#/%\\\p{Cc}\p{Cf}\p{Zl}\p{Zp}]|\b(?:https?|ftp):|\b(?:bearer|basic)\s+|\b(?:auth(?:orization)?|cookie|[a-z_-]*token|[a-z_-]*key(?:[-_]id)?|[a-z_-]*secret|[a-z_-]*signature|password|credentials?|fileid|taskid|encrypt(?:ed)?[-_ ]?(?:query[-_ ]?)?param)\s*[:=]/iu;
const numericCode = /(?:^|[\s(\[,;])(?:err(?:or)?[ _-]*code|errno|code|ret|status|http)(?:\s*[:=]\s*|\s+)(-?[0-9]{1,6})(?=$|[\s),;:\]])/iu;
const standaloneCode = /^(?:[45][0-9]{2}|-[0-9]{1,6})$/u;
const textCodes = /(?:^|[\s(\[,;])((?:ERR_)?(?:CDN_|UPLOAD_|REQUEST_BODY_|REQUEST_|CONNECT_|CONNECTION_|UPSTREAM_|ORIGIN_|READ_|WRITE_|BODY_|HTTP_)(?:TIMEOUT|TIMED_OUT)|ERR_TIMEOUT|ETIMEDOUT|ECONNRESET|ECONNABORTED|EPIPE|UND_ERR_(?:CONNECT|HEADERS|BODY)_TIMEOUT|(?:ERR_)?(?:CONTENT_LENGTH_MISMATCH|INVALID_CONTENT_LENGTH|PAYLOAD_TOO_LARGE|FILE_TOO_LARGE|SERVER_BUSY|RATE_LIMITED))(?=$|[\s),;:\]])/iu;

const reasons = [
  ['request body write timeout', /(?:\b(?:(?:write|writing|send) (?:request )?body|body (?:write|send))\b.{0,28}\b(?:timeout|timed out)\b|(?:写入|发送)请求体.{0,8}(?:超时|逾时))/u],
  ['request body read timeout', /(?:\b(?:request body|(?:read|reading|recv|receive) (?:request )?body|body read)\b.{0,28}\b(?:timeout|timed out)\b|请求体.{0,8}(?:超时|逾时))/u],
  ['connection timeout', /(?:\b(?:connect|connection|handshake)\b.{0,20}\b(?:timeout|timed out)\b|(?:连接|握手)(?:超时|逾时))/u],
  ['upstream response timeout', /(?:\b(?:upstream|origin|response|headers)\b.{0,20}\b(?:timeout|timed out)\b|(?:上游|源站|响应)(?:超时|逾时))/u],
  ['upload deadline exceeded', /\b(?:timeout|timed out|deadline exceeded)\b|超时|逾时/u],
  ['connection interrupted', /\b(?:connection (?:reset|aborted|closed)|broken pipe|unexpected eof|socket hang up)\b|连接(?:重置|中断|关闭)/u],
  ['upload length mismatch', /\b(?:length (?:mismatch|invalid)|(?:invalid|missing) (?:content )?length|incomplete (?:request )?body)\b|(?:长度不一致|长度不匹配|缺少内容长度|请求体不完整)/u],
  ['upload size limit', /\b(?:too large|size limit|file size exceeded)\b|(?:文件过大|超过大小限制)/u],
  ['upload rate limited', /\b(?:rate limit(?:ed)?|quota exceeded|too many requests|server busy)\b|(?:限流|超出配额|请求过多|服务繁忙)/u],
  ['upload authorization rejected', /\b(?:access denied|forbidden|unauthorized|expired (?:upload|request)|(?:upload|request) expired)\b|(?:拒绝访问|授权失败|上传已过期)/u],
  ['CDN upstream failure', /\b(?:internal server error|bad gateway|service unavailable|upstream error|origin error)\b|(?:服务器内部错误|上游错误|源站错误|服务不可用)/u],
];

export function cdnErrorMessage(value) {
  if (typeof value !== 'string' || value.length === 0) return undefined;
  // Classify a bounded prefix and reconstruct the message. Never return raw header substrings.
  const prefix = value.slice(0, headerLimit).split(unsafeSuffix, 1)[0].trim();
  const number = numericCode.exec(prefix)?.[1] ?? (standaloneCode.test(prefix) ? prefix : undefined);
  const text = textCodes.exec(prefix)?.[1]?.toUpperCase();
  const plain = prefix.toLowerCase().replaceAll(/[_-]+/gu, ' ');
  const reason = reasons.find(([, pattern]) => pattern.test(plain))?.[0];
  const code = [text, number && `code ${number}`].filter(Boolean).join(', ');
  const message = reason && code ? `${reason} (${code})` : (reason || code || '[redacted]');
  return value.length <= headerLimit && message.toLowerCase() === value.trim().toLowerCase()
    ? { message } : { message, messageRedacted: true };
}

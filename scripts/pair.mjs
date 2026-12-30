import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import qr from 'qrcode-terminal';

import { openCredentialStore, openQrCredentialStore } from '../offline/ilink/credential-store.js';
import { createIlinkQrClient } from '../offline/ilink/qr-client.js';

const clear = '\x1b[2J\x1b[H';

function terminal(input, output, controller) {
  const cancel = () => controller.abort();
  let pending;
  let text = '';
  function onData(bytes) {
    for (const ch of bytes.toString()) {
      if (ch === '\x03' || ch === '\x04') return cancel();
      if (!pending) continue;
      if (ch === '\r' || ch === '\n') {
        pending(text);
        pending = undefined;
        text = '';
      } else if (ch === '\x7f' || ch === '\b') text = text.slice(0, -1);
      else if (text.length < 12 && /^[0-9YES]$/u.test(ch)) text += ch;
      else return cancel();
    }
  }

  const wasRaw = input.isRaw;
  input.setRawMode(true);
  input.on('data', onData);
  input.once('end', cancel);
  input.once('error', cancel);
  process.once('SIGTERM', cancel);
  process.once('SIGINT', cancel);
  output.write('\x1b[?1049h' + clear + '正在申请一次性配对码…\r\n');
  return {
    show(display) {
      qr.generate(display, { small: true }, image => {
        const lines = image.trimEnd().split('\n');
        if (lines.length + 3 > output.rows || lines[0].length + 4 >= output.columns) {
          throw new Error('terminal_size');
        }
        output.write(clear + '请用本人微信扫码并在手机确认。5 分钟内有效，按 Ctrl+C 取消。\r\n' +
          '\x1b[97;40m  ' + lines.join('  \r\n  ') + '  \x1b[0m\r\n');
      });
    },
    async ask(prompt, signal) {
      signal.throwIfAborted();
      const line = Promise.withResolvers();
      const stop = () => line.reject(new Error('cancelled'));
      pending = line.resolve;
      signal.addEventListener('abort', stop, { once: true });
      output.write(clear + prompt);
      try { return await line.promise; }
      finally {
        signal.removeEventListener('abort', stop);
        pending = undefined;
        text = '';
      }
    },
    close() {
      process.removeListener('SIGINT', cancel);
      process.removeListener('SIGTERM', cancel);
      input.removeListener('data', onData);
      input.removeListener('end', cancel);
      input.removeListener('error', cancel);
      input.pause();
      input.setRawMode(wasRaw);
      output.write(clear + '\x1b[?1049l');
    },
  };
}

export async function pair(stateParent, input = process.stdin, output = process.stdout) {
  if (!input.isTTY || !output.isTTY || typeof input.setRawMode !== 'function') return 'terminal_required';
  const store = await openQrCredentialStore(stateParent);
  const previous = await openCredentialStore(stateParent);
  if (await store.load() || await previous.load()) return 'already_paired';

  const controller = new AbortController();
  const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(300_000)]);
  const ui = terminal(input, output, controller);
  let committing = false;
  try {
    const client = createIlinkQrClient();
    const { handle, display } = await client.issue({ signal });
    ui.show(display);
    let pin;
    let submittedPin = false;
    for (;;) {
      const result = await client.poll(handle, { pin, signal });
      pin = undefined;
      signal.throwIfAborted();
      if (result.status === 'wait' || result.status === 'scaned') {
        await delay(1000, undefined, { signal });
        continue;
      }
      if (result.status === 'need_verifycode' || result.status === 'confirmed_but_need_verifycode') {
        if (submittedPin) return 'verification_failed';
        pin = await ui.ask('请输入本次微信配对验证码并回车（不回显）：', signal);
        if (!/^\d{1,12}$/u.test(pin)) return 'verification_failed';
        submittedPin = true;
        continue;
      }
      if (result.status !== 'confirmed') return result.status;
      const confirm = await ui.ask('微信已确认。仅当刚才由你本人扫码时，输入 YES 并回车保存（不回显）：', signal);
      if (confirm !== 'YES') return 'cancelled';
      if (await previous.load()) return 'already_paired';
      signal.throwIfAborted();
      committing = true;
      const saved = await store.create({ pairingId: randomUUID(), scannerId: result.ilink_user_id,
        botId: result.ilink_bot_id, botToken: result.bot_token });
      return saved ? 'paired' : 'already_paired';
    }
  } catch (error) {
    if (committing) return 'store_unknown';
    if (signal.aborted) return controller.signal.aborted ? 'cancelled' : 'expired';
    return error.message === 'terminal_size' ? 'terminal_size' : 'unavailable';
  } finally { ui.close(); }
}

const messages = {
  paired: '已保存本人配对。请继续配置并启动 API。',
  terminal_required: '请使用本人独享的交互终端，禁止重定向。',
  terminal_size: '终端无法完整显示二维码。请扩大窗口后重试。',
  already_paired: '已有配对，未覆盖。请核对配对目录。',
  cancelled: '已取消配对。',
  expired: '配对码已过期。请重新申请。',
  verification_failed: '验证码未通过。请核对微信提示后再配对。',
  verify_code_blocked: '微信已限制验证码请求。请按手机提示处理。',
  scaned_but_redirect: '该账号需要其他服务地址，本次已停止。',
  binded_redirect: '微信提示已有绑定，本次已停止。',
  store_unknown: '保存结果不确定。请先检查配对目录，不要重复扫码。',
  unavailable: '配对未完成。请检查 iLink 可用性与网络。',
  storage: '无法读取配对目录。请核对路径、权限和已有记录。',
};

if (import.meta.main) {
  if (process.argv.length !== 2) {
    console.error('用法：node --env-file=/path/to/api.env scripts/pair.mjs');
    process.exitCode = 1;
  } else {
    const result = await pair(process.env.DOTBRIDGE_ILINK_STATE_PARENT).catch(() => 'storage');
    console.error(messages[result] ?? messages.unavailable);
    if (result !== 'paired') process.exitCode = 1;
  }
}

import { execFile } from 'node:child_process';
import { isIP } from 'node:net';

const executable = '/usr/bin/ss';
const cadenceMs = 2000;
const sampleTimeoutMs = 200;
const maxParallelSamples = 4;
let runningSamples = 0;

const counters = {
  ackedBytes: /(?:^|\s)bytes_acked:(\d+)(?=\s|$)/u,
  sentBytes: /(?:^|\s)bytes_sent:(\d+)(?=\s|$)/u,
  retransmittedBytes: /(?:^|\s)bytes_retrans:(\d+)(?=\s|$)/u,
  retransmittedSegments: /(?:^|\s)retrans:\d+\/(\d+)(?=\s|$)/u,
  receiveWindowLimitedMs: /(?:^|\s)rwnd_limited:(\d+)ms(?=\(|\s|$)/u,
  sendBufferLimitedMs: /(?:^|\s)sndbuf_limited:(\d+)ms(?=\(|\s|$)/u,
};

function numeric(value) {
  const number = value === undefined ? undefined : Number(value);
  return Number.isSafeInteger(number) && number >= 0 ? number : undefined;
}

function address(value) {
  if (typeof value !== 'string' || value.includes('%')) return undefined;
  switch (isIP(value)) {
    case 4:
      return { normalized: value, filter: value };
    case 6: {
      const hostname = new URL(`http://[${value}]/`).hostname;
      const ipv6 = hostname.slice(1, -1);
      const mapped = /^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/u.exec(ipv6);
      if (!mapped) return { normalized: ipv6, filter: hostname };
      const high = Number.parseInt(mapped[1], 16), low = Number.parseInt(mapped[2], 16);
      return { normalized: [high >> 8, high & 255, low >> 8, low & 255].join('.') };
    }
    default:
      return undefined;
  }
}

function endpoints(socket) {
  const local = address(socket?.localAddress), remote = address(socket?.remoteAddress);
  const localPort = socket?.localPort, remotePort = socket?.remotePort;
  if (!local || !remote || ![localPort, remotePort].every(port => Number.isInteger(port) && port > 0 && port <= 65535)) {
    return undefined;
  }
  return { local, remote, localPort, remotePort };
}

function matchesEndpoint(value, target, port) {
  const split = value.lastIndexOf(':');
  if (split < 1 || value.slice(split + 1) !== String(port)) return false;
  const host = value.slice(0, split).replace(/^\[(.*)\]$/u, '$1');
  return address(host)?.normalized === target.normalized;
}

function parseSnapshot(output, tuple) {
  if (typeof output !== 'string') return undefined;
  let result;
  for (const line of output.split(/\r?\n/u)) {
    const row = /^(?:(?:tcp|tcp6)\s+)?(?:ESTAB\s+)?\d+\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*)$/u.exec(line.trim());
    if (!row || !matchesEndpoint(row[2], tuple.local, tuple.localPort) ||
        !matchesEndpoint(row[3], tuple.remote, tuple.remotePort)) continue;
    if (result) return undefined;
    const fields = row[4];
    const socketCookie = /(?:^|\s)sk:([a-f0-9]+)(?=\s|$)/iu.exec(fields)?.[1];
    if (!socketCookie || /^0+$/u.test(socketCookie)) continue;
    const tcp = {};
    for (const [name, pattern] of Object.entries(counters)) {
      const value = numeric(pattern.exec(fields)?.[1]);
      if (value !== undefined) tcp[name] = value;
    }
    // TCP_INFO reports total_retrans before bytes_acked. ss hides a zero
    // total. Retransmitted bytes are zero if no segments were retransmitted.
    if (tcp.ackedBytes !== undefined && !/(?:^|\s)retrans:/u.test(fields)) tcp.retransmittedSegments = 0;
    if (tcp.retransmittedSegments === 0) tcp.retransmittedBytes ??= 0;
    result = { socketCookie, tcp, sendQueue: numeric(row[1]),
      unsent: numeric(/(?:^|\s)notsent:(\d+)(?=\s|$)/u.exec(fields)?.[1]),
      receiveWindow: numeric(/(?:^|\s)snd_wnd:(\d+)(?=\s|$)/u.exec(fields)?.[1]) };
  }
  return result;
}

function ssArgs({ local, remote, localPort, remotePort }) {
  const args = ['-H', '-O', '-t', '-i', '-n', '-e', 'state', 'established'];
  // Mapped peers can be represented as either family by ss. Filter both ports
  // in the kernel and require the exact normalized four-tuple in the output.
  if (!local.filter || !remote.filter) {
    return [...args, 'sport', '=', `:${localPort}`, 'and', 'dport', '=', `:${remotePort}`];
  }
  return [...args, 'src', `${local.filter}:${localPort}`, 'and', 'dst', `${remote.filter}:${remotePort}`];
}

function readSs(args) {
  return new Promise(resolve => {
    execFile(executable, args, { timeout: sampleTimeoutMs, killSignal: 'SIGKILL', maxBuffer: 8192, env: { LC_ALL: 'C' } },
      (error, output) => resolve({ output: error ? undefined : output,
        unavailable: error?.code === 'ENOENT' || error?.code === 'EACCES' }));
  });
}

export function createCdnTcpTelemetry(socket, { platform = process.platform, read = readSs } = {}) {
  const tuple = platform === 'linux' && !socket?.destroyed ? endpoints(socket) : undefined;
  if (!tuple || typeof socket.once !== 'function' || typeof socket.removeListener !== 'function') {
    return { async finish() {} };
  }
  const createdAt = performance.now();
  const args = ssArgs(tuple);
  let initial, latest, activeSample, interval, finishing;
  let samples = 0, exhausted = false;

  const live = () => {
    if (socket.destroyed) return false;
    const current = endpoints(socket);
    return current?.local.normalized === tuple.local.normalized && current.localPort === tuple.localPort &&
      current.remote.normalized === tuple.remote.normalized && current.remotePort === tuple.remotePort;
  };

  function pause() {
    clearInterval(interval);
    socket.removeListener('close', pause);
  }

  async function capture(terminalBytesWritten) {
    if (!live() || exhausted || runningSamples >= maxParallelSamples) return false;
    runningSamples++;
    try {
      const { output, unavailable } = await read(args);
      if (unavailable) { exhausted = true; pause(); }
      if (!live() || (terminalBytesWritten !== undefined && socket.bytesWritten !== terminalBytesWritten)) return false;
      const snapshot = parseSnapshot(output, tuple);
      if (!snapshot) return false;
      if (initial && snapshot.socketCookie !== initial.socketCookie) {
        exhausted = true;
        pause();
        return false;
      }
      const sample = { ...snapshot, at: performance.now() };
      initial ??= sample;
      latest = sample;
      samples++;
      return true;
    } catch { return false; }
    finally { runningSamples--; }
  }

  function sample() {
    activeSample ??= capture().finally(() => { activeSample = undefined; });
    return activeSample;
  }

  function summary(terminal, finishedAt) {
    if (!latest) return { status: 'unavailable', samples };
    const result = { status: terminal && samples > 1 ? 'complete' : 'partial', samples,
      firstSampleDelayMs: Math.round(initial.at - createdAt),
      lastSampleAgeMs: Math.max(0, Math.round(finishedAt - latest.at)) };
    if (samples > 1) {
      result.sampleWindowMs = Math.round(latest.at - initial.at);
      for (const name of Object.keys(counters)) {
        const before = initial.tcp[name], after = latest.tcp[name];
        // Absent counters still have no usable baseline or latest value.
        if (before !== undefined && after !== undefined && after >= before) result[name] = after - before;
      }
    }
    for (const [name, value] of Object.entries({ lastSendQueueBytes: latest.sendQueue,
      lastUnsentBytes: latest.unsent, lastReceiveWindowBytes: latest.receiveWindow })) {
      if (value !== undefined) result[name] = value;
    }
    return result;
  }

  socket.once('close', pause);
  interval = setInterval(sample, cadenceMs);
  interval.unref();
  void sample();
  return { finish() {
    if (finishing) return finishing;
    const finishedAt = performance.now();
    const terminalBytesWritten = numeric(socket.bytesWritten);
    finishing = (async () => {
      pause();
      if (activeSample) {
        await activeSample;
        return summary(false, finishedAt);
      }
      // HTTP keepalive can put new traffic on this connection after headers.
      const terminal = terminalBytesWritten !== undefined && await capture(terminalBytesWritten);
      return summary(terminal, finishedAt);
    })().catch(() => summary(false, finishedAt));
    return finishing;
  } };
}

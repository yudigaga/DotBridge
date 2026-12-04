import { timingSafeEqual } from 'node:crypto';
import { setTimeout as wait } from 'node:timers/promises';
export { DurableObject } from './durable.mjs';

// The sealed Worker uses the byte-array method available in its production runtime.
if (!Uint8Array.prototype.toHex) {
  Object.defineProperty(Uint8Array.prototype, 'toHex', {
    configurable: true, writable: true,
    value() { return Buffer.from(this.buffer, this.byteOffset, this.byteLength).toString('hex'); },
  });
}

if (!crypto.subtle.timingSafeEqual) {
  const bytes = (input) => ArrayBuffer.isView(input)
    ? Buffer.from(input.buffer, input.byteOffset, input.byteLength) : Buffer.from(input);
  Object.defineProperty(crypto.subtle, 'timingSafeEqual', {
    configurable: true,
    value(left, right) { return timingSafeEqual(bytes(left), bytes(right)); },
  });
}

if (!globalThis.scheduler) Object.defineProperty(globalThis, 'scheduler', { value: { wait }, configurable: true });

export class WorkerEntrypoint {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }
}

const OPENAI_DOMAINS = ['openai.com', 'chatgpt.com'];
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function trustedCallbackTarget(value) {
  if (typeof value !== 'string' || value.length > 2048 || !value.startsWith('https://') || /[\u0000-\u0020\u007f\s\\#]/u.test(value)) return null;
  const authority = value.slice(8).split(/[/?]/, 1)[0];
  if (!authority || authority.includes('@') || authority.includes('%')) return null;
  try {
    const url = new URL(value);
    const host = url.hostname;
    if (url.username || url.password || url.port || host.length > 253 || !host.split('.').every((label) => DNS_LABEL.test(label))) return null;
    return OPENAI_DOMAINS.some((domain) => host === domain || host.endsWith(`.${domain}`)) ? url : null;
  } catch {
    return null;
  }
}

export function trustedCallbackOrigin(value) {
  const origin = trustedCallbackTarget(value)?.origin;
  return origin && origin === value ? origin : null;
}

// Samples reflect authenticated requests observed by this API process.
export function createBridgeHealth() {
  const activity = new Map();
  let lastIssue = null;
  function recent(name, now) {
    const observedAt = activity.get(name) ?? null;
    const fresh = observedAt !== null && now >= observedAt && now - observedAt < 30_000;
    return { state: fresh ? 'observed' : 'unknown', observedAt };
  }
  function lease(deadline, now) {
    if (deadline == null) return { state: 'missing', remainingSeconds: null, observedAt: now };
    return { state: deadline > now ? 'active' : 'expired',
      remainingSeconds: Math.max(0, Math.floor((deadline - now) / 1000)), observedAt: now };
  }
  return {
    observe(name) { activity.set(name, Date.now()); },
    issue(reason) { lastIssue = { reason, observedAt: Date.now() }; },
    snapshot({ at, inbound, due, active, replies, receiveFiles, sendFiles }) {
      return {
        messaging: { state: replies ? 'enabled' : 'paused', observedAt: at },
        subscriptions: { inbound: lease(inbound, at), due: lease(due, at) },
        peer: recent('peer', at), relay: recent('relay', at), dispatch: recent('dispatch', at),
        attachments: { receiveConfigured: receiveFiles, sendConfigured: sendFiles,
          observedAt: at, peerActivity: recent('peer', at).state },
        tasks: { active, observedAt: at }, lastIssue
      };
    },
  };
}

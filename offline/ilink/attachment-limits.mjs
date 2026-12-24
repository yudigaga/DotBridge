export const inlineAttachmentBytes = 8 * 1024 * 1024;
export const eventArtifactBytes = 10 * 1024 * 1024;
export const inboundOriginalBytes = 100 * 1024 * 1024;
export const largeInboundLifetimeMs = 60 * 60_000;
export const selectedOriginalBytes = 100 * 1024 * 1024;
export const attachmentChunkBytes = 128 * 1024;

export const selectedLargeStageThresholdBytes = 32 * 1024 * 1024;
export const selectedStageIpcTimeoutMs = 120_000;
export const selectedUploadAttempts = 3;
const selectedEventWindowMs = 2 * 60 * 60_000;
export const selectedSubmitOverheadMs = 25_000;
export const selectedSubmitTimeoutMs = selectedEventWindowMs + selectedSubmitOverheadMs;

export function selectedUploadBudgetMs(byteCount) {
  // Reserve 15 seconds for setup and response at a transfer rate of 320 Kbit/s.
  return Math.max(25_000, Math.ceil(byteCount / 40) + 15_000);
}

export function selectedRetryBudgetMs(byteCount) {
  return Math.min(selectedEventWindowMs, selectedUploadAttempts * selectedUploadBudgetMs(byteCount) + selectedSubmitOverheadMs);
}

export function selectedHandoffBudgetMs(byteCount) {
  return Math.max(10 * 60_000, selectedRetryBudgetMs(byteCount));
}

export function selectedStagingBudgetMs(byteCount) {
  // Allow up to three seconds per 128 KiB MCP chunk before the private handoff.
  const transfer = Math.ceil(byteCount / attachmentChunkBytes) * 3_000 + 15_000;
  const minimum = byteCount <= inlineAttachmentBytes ? 120_000 : 15 * 60_000;
  return Math.min(selectedEventWindowMs, Math.max(minimum, transfer + selectedHandoffBudgetMs(byteCount)));
}

import { eventArtifactBytes, inboundOriginalBytes } from '../offline/ilink/attachment-limits.mjs';

export const segmentedChunkBytes = 128 * 1024;
export const segmentedChunkEncodedChars = 4 * Math.ceil(segmentedChunkBytes / 3);
export const batchedChunkBytes = 1024 * 1024;
export const batchedChunkEncodedChars = 4 * Math.ceil(batchedChunkBytes / 3);
export const handoffTicketPattern = '^[A-Za-z0-9_-]{1,4096}\\.[A-Za-z0-9_-]{86}$';
const ticketFormat = new RegExp(handoffTicketPattern, 'u');

export function validateSegmentInput(input, chunkBytes = segmentedChunkBytes, maxBytes = eventArtifactBytes) {
  if (chunkBytes !== segmentedChunkBytes && chunkBytes !== batchedChunkBytes) return false;
  if (maxBytes !== eventArtifactBytes && (maxBytes !== inboundOriginalBytes || chunkBytes !== batchedChunkBytes)) return false;
  const encodedChars = chunkBytes === batchedChunkBytes ? batchedChunkEncodedChars : segmentedChunkEncodedChars;
  return input !== null && typeof input === 'object' && !Array.isArray(input) &&
    Object.keys(input).length === 3 && ['ticket', 'offset', 'data'].every(key => Object.hasOwn(input, key)) &&
    typeof input.ticket === 'string' && ticketFormat.test(input.ticket) &&
    Number.isSafeInteger(input.offset) && input.offset >= 0 && input.offset < maxBytes &&
    input.offset % chunkBytes === 0 &&
    typeof input.data === 'string' && input.data.length >= 4 && input.data.length <= encodedChars &&
    input.data.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$(?![\s\S])/u.test(input.data);
}

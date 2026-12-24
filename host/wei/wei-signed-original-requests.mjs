import { createSignedOriginalCheckpoint } from './wei-signed-original-checkpoint.mjs';

export function createSignedOriginalRequests(options) {
  const { batch, progress } = createSignedOriginalCheckpoint(options);
  return { batch, progress,
    async receipt(input, request) {
      const result = await progress(input, request);
      return result?.outcome === 'saved' ? result : null;
    },
  };
}

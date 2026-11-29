// Ordinary refreshes share the active pass. Source mutations can request one
// additional pass because the active one may have read the previous registry.
export function createDiscoveryQueue(run: (signal: AbortSignal) => Promise<void>, idle: () => void) {
  let active: AbortController | undefined;
  let pending = false;

  return {
    request(afterCurrent = false) {
      if (active) {
        pending ||= afterCurrent;
        return;
      }
      const controller = new AbortController();
      active = controller;
      async function drain() {
        try {
          do {
            pending = false;
            await run(controller.signal);
          } while (pending && !controller.signal.aborted);
        } finally {
          if (active === controller) {
            active = undefined;
            idle();
          }
        }
      }
      void drain();
    },
    cancel() {
      active?.abort();
      active = undefined;
      pending = false;
    },
  };
}

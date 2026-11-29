import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { APIError } from "./api";
import type { Scan, Source, SourceInput, SourceMutation } from "./api";
import { createDiscoveryQueue } from "./discovery-queue";
import type { MessageKey } from "./i18n";
import { useSession } from "./session";

type DiscoveryState = {
  scanning: boolean;
  result?: Scan;
  sources?: Source[];
  completedAt?: Date;
  scanCurrent: boolean;
  scanError?: MessageKey;
  sourcesError: boolean;
  sourceDurabilityWarning: boolean;
};
type Discovery = DiscoveryState & {
  activeSources?: number;
  mutating: boolean;
  rescan: () => void;
  saveSource: (values: SourceInput, id?: string) => Promise<void>;
  toggleSource: (source: Source) => Promise<void>;
  removeSource: (id: string) => Promise<void>;
  selectKeyOnNavigation: (groupId: number) => void;
  takeKeySelection: (snapshot: Scan | undefined) => number | undefined;
};
const DiscoveryContext = createContext<Discovery | null>(null);

export function DiscoveryProvider({ children }: { children: ReactNode }) {
  const { api } = useSession();
  const [state, setState] = useState<DiscoveryState>({
    scanning: true, scanCurrent: false, sourcesError: false, sourceDurabilityWarning: false,
  });
  const revision = useRef(0);
  const mutation = useRef<AbortController | null>(null);
  const [mutating, setMutating] = useState(false);

  const keySelection = useRef<{ snapshot: Scan; groupId: number } | null>(null);
  const takeKeySelection = useCallback((snapshot: Scan | undefined) => {
    const pending = keySelection.current;
    keySelection.current = null;
    return pending && pending.snapshot === snapshot ? pending.groupId : undefined;
  }, []);

  const queue = useMemo(() => createDiscoveryQueue(async (signal) => {
    const startedAt = revision.current;
    const isCurrent = () => !signal.aborted && startedAt === revision.current;
    setState((last) => ({ ...last, scanning: true, scanError: undefined, sourcesError: false }));
    const sources = api.sources(signal).then(({ sources }) => {
      if (isCurrent()) setState((last) => ({ ...last, sources }));
    }).catch(() => {
      if (isCurrent()) setState((last) => ({ ...last, sourcesError: true }));
    });
    const scan = api.scan(signal).then((result) => {
      if (isCurrent()) setState((last) => ({
        ...last, result, scanCurrent: true, completedAt: result.summary.canceled ? last.completedAt : new Date(),
      }));
    }).catch((err: unknown) => {
      if (isCurrent()) setState((last) => ({
        ...last, scanError: err instanceof APIError && err.status === 429 ? "scanBusy" : "scanFailed",
      }));
    });
    await Promise.all([scan, sources]);
  }, () => setState((last) => ({ ...last, scanning: false }))), [api]);

  useEffect(() => {
    queue.request();
    return () => {
      mutation.current?.abort();
      queue.cancel();
    };
  }, [queue]);

  async function apply(operation: (signal: AbortSignal) => Promise<SourceMutation>, removed?: string) {
    if (mutation.current) return;
    const controller = new AbortController();
    mutation.current = controller;
    setMutating(true);
    try {
      const response = await operation(controller.signal);
      if (controller.signal.aborted) return;
      if (!response.applied) throw new Error("Source mutation was not applied");
      revision.current++;
      const updated = response.source;
      setState((last) => {
        let sources = last.sources;
        if (sources && removed !== undefined) sources = sources.filter(({ id }) => id !== removed);
        if (sources && updated) {
          sources = sources.some(({ id }) => id === updated.id)
            ? sources.map((source) => source.id === updated.id ? updated : source)
            : [...sources, updated];
        }
        return { ...last, sources, sourceDurabilityWarning: !response.durable, scanCurrent: false };
      });
      queue.request(true);
    } finally {
      mutation.current = null;
      if (!controller.signal.aborted) setMutating(false);
    }
  }

  return <DiscoveryContext.Provider value={{
    ...state,
    activeSources: state.sources?.filter((source) => !source.disabled).length,
    mutating,
    rescan: () => queue.request(),
    saveSource: (values, id) => apply((signal) => id === undefined
      ? api.addSource(values, signal) : api.patchSource(id, values, signal)),
    toggleSource: (source) => apply((signal) => api.patchSource(source.id, { disabled: !source.disabled }, signal)),
    removeSource: (id) => apply((signal) => api.removeSource(id, signal), id),
    selectKeyOnNavigation: (groupId) => {
      if (state.result) keySelection.current = { snapshot: state.result, groupId };
    },
    takeKeySelection,
  }}>{children}</DiscoveryContext.Provider>;
}

export const useDiscovery = () => useContext(DiscoveryContext);

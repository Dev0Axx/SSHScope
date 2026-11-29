import { useEffect, useState } from "react";
import { useSession } from "./session";

export type Health = { status: "checking" | "online" | "offline"; version?: string; os?: string; arch?: string };

export function useHealth(): Health {
  const { api } = useSession();
  const [health, setHealth] = useState<Health>({ status: "checking" });

  useEffect(() => {
    const controller = new AbortController();
    let checking = false;
    function check() {
      if (checking || document.visibilityState !== "visible") return;
      checking = true;
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]);
      void api.health(signal).then((reply) => {
        if (!controller.signal.aborted) setHealth({ status: "online", version: reply.version, os: reply.os, arch: reply.arch });
      }).catch(() => {
        if (!controller.signal.aborted) setHealth((last) => ({ ...last, status: "offline" }));
      }).finally(() => { checking = false; });
    }
    check();
    const timer = window.setInterval(check, 30_000);
    document.addEventListener("visibilitychange", check);
    window.addEventListener("focus", check);
    return () => {
      controller.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", check);
      window.removeEventListener("focus", check);
    };
  }, [api]);

  return health;
}

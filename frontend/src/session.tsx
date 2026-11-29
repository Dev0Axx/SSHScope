import { createContext, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { createAPI, getSession, setSession, takeLaunch, APIError } from "./api";
import type { API } from "./api";
import type { MessageKey } from "./i18n";

type Phase = "checking" | "signedOut" | "ready";
type Session = { api: API; phase: Phase; notice?: MessageKey; logout: () => void };

const SessionContext = createContext<Session | null>(null);

export function SessionProvider({ consumeLaunch, children }: { consumeLaunch: () => string | null; children: ReactNode }) {
  const [phase, setPhase] = useState<Phase>("checking");
  const [notice, setNotice] = useState<MessageKey>();
  const attempt = useRef<AbortController | null>(null);
  const api = useMemo(() => createAPI(() => {
    setSession(null);
    setNotice("expired");
    setPhase("signedOut");
  }), []);

  useEffect(() => {
    function authenticate(credential: string | null) {
      attempt.current?.abort();
      const controller = new AbortController();
      attempt.current = controller;
      const { signal } = controller;
      setNotice(undefined);
      setPhase("checking");

      async function verify(token: string | null) {
        if (token) {
          const reply = await api.exchange(token, signal);
          if (signal.aborted) return;
          setSession(reply.sessionToken);
        }
        if (!getSession()) {
          setPhase("signedOut");
          return;
        }
        await api.session(signal);
        if (!signal.aborted) setPhase("ready");
      }
      void verify(credential).catch((error: unknown) => {
        if (signal.aborted) return;
        setSession(null);
        setNotice(error instanceof APIError && error.status === 401 ? "expired" : "authFailed");
        setPhase("signedOut");
      });
    }
    function handleHash() {
      const next = takeLaunch();
      if (next) authenticate(next);
    }
    authenticate(consumeLaunch());
    window.addEventListener("hashchange", handleHash);
    return () => {
      attempt.current?.abort();
      window.removeEventListener("hashchange", handleHash);
    };
  }, [api, consumeLaunch]);

  useEffect(() => {
    if (phase !== "ready") return;
    const controller = new AbortController();
    const check = () => {
      if (document.visibilityState === "visible") void api.session(controller.signal).catch(() => {});
    };
    const timer = window.setInterval(check, 30_000);
    window.addEventListener("focus", check);
    return () => {
      controller.abort();
      window.clearInterval(timer);
      window.removeEventListener("focus", check);
    };
  }, [api, phase]);

  function logout() {
    const current = new AbortController();
    attempt.current?.abort();
    attempt.current = current;
    const request = api.logout();
    setSession(null);
    setNotice(undefined);
    setPhase("signedOut");
    void request.catch((error: unknown) => {
      if (!current.signal.aborted && !(error instanceof APIError && error.status === 401)) setNotice("logoutFailed");
    });
  }

  return <SessionContext.Provider value={{ api, phase, notice, logout }}>{children}</SessionContext.Provider>;
}

export function useSession() {
  const value = useContext(SessionContext);
  if (!value) throw new Error("Missing SessionProvider");
  return value;
}

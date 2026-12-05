import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import type { Language, Preferences, Theme } from "./api";
import { browserLanguage, messages } from "./i18n";
import type { MessageKey } from "./i18n";
import { useSession } from "./session";

type UIState = {
  prefs: Preferences; language: "en" | "ru"; text: typeof messages.en;
  busy: boolean; notice?: MessageKey; change: (patch: Partial<Preferences>) => void;
};
export const themes: readonly Theme[] = ["light", "medium", "dark", "nord", "sand"];
export const languages: readonly Language[] = ["ru", "en"];

const UIContext = createContext<UIState | null>(null);

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const { phase, api } = useSession();
  const [prefs, setPrefs] = useState<Preferences>({ theme: "medium" });
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<MessageKey>();
  const request = useRef<AbortController | null>(null);
  const operation = useRef<"load" | "save" | null>(null);
  const refreshAfterSave = useRef(false);
  const language = prefs.language ?? browserLanguage();

  useEffect(() => {
    document.documentElement.dataset.theme = prefs.theme;
    document.documentElement.lang = language;
  }, [prefs.theme, language]);

  const refresh = useCallback(() => {
    const controller = request.current;
    if (!controller || controller.signal.aborted) return;
    if (operation.current === "save") {
      refreshAfterSave.current = true;
      return;
    }
    if (operation.current) return;
    operation.current = "load";
    setBusy(true);
    void api.preferences(controller.signal)
      .then((value) => { if (!controller.signal.aborted) setPrefs(value); })
      .catch(() => { if (!controller.signal.aborted) setNotice((last) => last ?? "preferencesFailed"); })
      .finally(() => {
        if (!controller.signal.aborted) {
          operation.current = null;
          setBusy(false);
        }
      });
  }, [api]);

  useEffect(() => {
    if (phase !== "ready") return;
    const controller = new AbortController();
    request.current = controller;
    setNotice(undefined);
    refresh();
    window.addEventListener("focus", refresh);
    return () => {
      window.removeEventListener("focus", refresh);
      controller.abort();
      request.current = null;
      operation.current = null;
      refreshAfterSave.current = false;
    };
  }, [phase, refresh]);

  function change(patch: Partial<Preferences>) {
    const controller = request.current;
    if (phase !== "ready" || operation.current || !controller) return;
    operation.current = "save";
    setBusy(true);
    setNotice(undefined);
    const previous = prefs;
    setPrefs({ ...prefs, ...patch });
    void api.savePreferences(patch, controller.signal)
      .then(({ durable, ...value }) => {
        if (controller.signal.aborted) return;
        setPrefs(value);
        if (!durable) setNotice("durability");
      })
      .catch(() => {
        if (controller.signal.aborted) return;
        setPrefs(previous);
        setNotice("saveFailed");
      })
      .finally(() => {
        if (controller.signal.aborted) return;
        operation.current = null;
        setBusy(false);
        if (refreshAfterSave.current) {
          refreshAfterSave.current = false;
          refresh();
        }
      });
  }

  return <UIContext.Provider value={{ prefs, language, text: messages[language], busy, notice, change }}>{children}</UIContext.Provider>;
}

export function usePreferences() {
  const value = useContext(UIContext);
  if (!value) throw new Error("Missing PreferencesProvider");
  return value;
}

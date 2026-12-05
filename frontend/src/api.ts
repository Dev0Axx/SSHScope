export type Theme = "light" | "medium" | "dark" | "nord" | "sand";
export type Language = "ru" | "en";
export type Preferences = { theme: Theme; language?: Language };
export type Source = { id: string; path: string; kind: "directory" | "file"; purpose: "all" | "keys" | "configs"; isDefault: boolean; disabled: boolean };
export type SourceInput = Pick<Source, "path" | "kind" | "purpose" | "disabled">;
export type SourceMutation = { applied: boolean; durable: boolean; source?: Source };
export type KeyGroup = { id: number; fingerprint?: string };
export type KeyFile = {
  id: number; groupId: number; path?: string; sourceId?: string;
  kind: "private_key" | "public_key" | "certificate";
  format?: string; permissions: string; algorithm?: string; bits?: number;
  fingerprint?: string; fingerprintVerified: boolean;
  status: "valid" | "locked" | "invalid" | "unsupported"; encrypted?: boolean;
};
export type Condition = { kind: "global" | "host" | "match"; line?: number };
export type Diagnostic = { stage: string; code: string; message: string; path?: string; sourceId?: string; line?: number };
export type Include = { id: number; parentId?: number; fromConfigurationId: number; toConfigurationId?: number; line: number; argumentIndex: number; condition: Condition; status: string };
export type ConnectionKind = "hostname" | "user" | "port" | "proxyjump" | "localforward" | "remoteforward" | "dynamicforward";
export type JumpHop = { host: string; user?: string; port?: number };
export type ForwardEndpoint = { host?: string; port: number };
export type ConnectionDeclaration = {
  configurationId: number; line: number; condition: Condition; kind: ConnectionKind;
  status: "valid" | "invalid" | "unsupported" | "disabled";
  host?: string; user?: string; port?: number; hops?: JumpHop[];
  forward?: { mode: "tcp" | "socks"; listen: ForwardEndpoint; destination?: ForwardEndpoint };
};
export type Scan = {
  keys: KeyGroup[]; certificates: KeyGroup[]; keyFiles: KeyFile[];
  configurations: { id: number; path?: string; sourceId?: string }[];
  hosts: { configurationId: number; line: number; alias: string }[];
  includes: Include[];
  identities: { configurationId: number; line: number; condition: Condition; status: string; includeIds: number[]; keyFileId?: number }[];
  diagnostics: Diagnostic[];
  declarations: ConnectionDeclaration[];
  summary: { filesAttempted: number; bytesRead: number; partial: boolean; truncated: boolean; canceled: boolean; responseTruncated: boolean };
};

const sessionKey = "sshscope-session";

export function getSession() {
  return sessionStorage.getItem(sessionKey);
}
export function setSession(token: string | null) {
  if (token !== null) {
    sessionStorage.setItem(sessionKey, token);
    return;
  }
  try {
    sessionStorage.removeItem(sessionKey);
  } catch {
    // Browser policy may block session storage for the entire origin.
  }
}

export class APIError extends Error {
  constructor(readonly status: number, readonly code?: string) {
    super(`HTTP ${status}`);
  }
}

export function createAPI(onUnauthorized: () => void) {
  const origin = window.location.origin;

  async function request<T>(path: `/api/v1/${string}`, {
    method = "GET", body, signal, authenticated = true,
  }: { method?: "GET" | "PATCH" | "POST" | "DELETE"; body?: object; signal?: AbortSignal; authenticated?: boolean } = {}): Promise<T> {
    const url = new URL(path, origin);
    if (url.origin !== origin || !url.pathname.startsWith("/api/v1/")) throw new Error("Unexpected API URL");
    const token = authenticated ? getSession() : null;
    const headers = new Headers({ Accept: "application/json" });
    if (token) headers.set("Authorization", `Bearer ${token}`);
    if (body !== undefined) {
      headers.set("Content-Type", "application/json");
      headers.set("X-SSHScope-Request", "1");
    }
    const response = await fetch(url, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
      signal, credentials: "omit", redirect: "error", cache: "no-store",
    });
    if (authenticated && response.status === 401 && token === getSession()) onUnauthorized();
    if (!response.ok) {
      const failure = await (response.json() as Promise<{ error?: { code?: string } }>).catch(() => null);
      throw new APIError(response.status, failure?.error?.code);
    }
    if (response.status === 204) return undefined as T;
    return response.json() as Promise<T>;
  }

  return {
    health: (signal?: AbortSignal) => request<{ status: "ok"; version?: string; os?: string; arch?: string }>("/api/v1/health", { authenticated: false, signal }),
    exchange: (launch: string, signal: AbortSignal) =>
      request<{ sessionToken: string }>("/api/v1/auth/exchange", { method: "POST", body: { launch }, signal }),
    session: (signal?: AbortSignal) => request<{ authenticated: true }>("/api/v1/auth/session", { signal }),
    logout: () => request<void>("/api/v1/auth/logout", { method: "POST", body: {} }),
    preferences: (signal: AbortSignal) => request<Preferences>("/api/v1/preferences", { signal }),
    savePreferences: (body: Partial<Preferences>, signal: AbortSignal) =>
      request<Preferences & { durable: boolean }>("/api/v1/preferences", { method: "PATCH", body, signal }),
    sources: (signal: AbortSignal) => request<{ sources: Source[] }>("/api/v1/sources", { signal }),
    addSource: (body: SourceInput, signal: AbortSignal) =>
      request<SourceMutation>("/api/v1/sources", { method: "POST", body, signal }),
    patchSource: (id: string, body: Partial<SourceInput>, signal: AbortSignal) =>
      request<SourceMutation>(`/api/v1/sources/${encodeURIComponent(id)}`, { method: "PATCH", body, signal }),
    removeSource: (id: string, signal: AbortSignal) =>
      request<SourceMutation>(`/api/v1/sources/${encodeURIComponent(id)}`, { method: "DELETE", body: {}, signal }),
    scan: (signal: AbortSignal) => request<Scan>("/api/v1/scan", { method: "POST", body: {}, signal }),
  };
}

export type API = ReturnType<typeof createAPI>;

export function takeLaunch() {
  const fragment = window.location.hash;
  if (!fragment) return null;
  const launch = new URLSearchParams(fragment.slice(1)).get("launch");
  if (launch !== null) history.replaceState(history.state, "", window.location.pathname + window.location.search);
  return launch;
}

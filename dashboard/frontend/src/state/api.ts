// The only way this page talks to the program behind it.

export type Site = { site_name: string; username_hint: string; updated_at: string; login_url: string; has_notes: boolean };
export type Key = {
  name: string; service_hint: string; updated_at: string; project: string | null;
  key_name: string; source: string | null; stale: boolean; has_notes: boolean;
};
export type Note = { title: string; category: string; updated_at: string };

export type Start = {
  username: string; csrf_token: string;
  entries: Site[] | null; entries_error: string | null; entries_recovery: string | null;
  api_keys: Key[] | null; api_keys_error: string | null; api_keys_recovery: string | null;
};

export type Tool =
  | "use_credential" | "browser_login" | "verify_api_key"
  | "run_with_credential" | "export_key_to_env_file" | "export_key_to_mcp_config";
export type Cell = "you" | "shared" | "rule" | "blocked";
export type Mode = "standard" | "enforce" | "audit" | "off";
export type Rule = {
  name: string; kind: "site" | "key" | "rule"; project?: string | null; label?: string;
  tools: Record<Tool, Cell>; hosts: string[]; ask: boolean; asks: boolean; mode: Mode | ""; effective_mode: Mode;
};
export type Policy = {
  mode: Mode; items: Rule[]; others: Rule[]; shell: boolean; paths: string[];
  reveal: "human-only" | "strict" | "open"; approval_seconds: number; warnings: string[]; read_only: boolean;
};

export type Happened = {
  at: string; who: "you" | "agent" | "program"; agent: string | null;
  what: string; entry: string | null; tone: "allowed" | "refused"; result: string;
};
export type Agent = {
  id: string; name: string; status: "healthy" | "attention" | "silent" | "off"; fix: string;
  version: string | null; outdated: boolean; client_version: string | null; vault: string | null;
  started_at: string; seen_at: string; ended_at: string | null; last: Happened | null;
};
export type Account = {
  username: string; email: string | null; codes: number | null;
  backups: { id: string; created_at: string | null; verified_at: string | null; old: boolean }[];
  version: string; news: string[]; mcp_version: string | null;
};
export type SignedIn = { username: string; warning?: string | null; recovery_codes?: string[] | null };

export class ApiError extends Error {
  constructor(readonly status: number, message: string, readonly needsPassword = false) {
    super(message);
  }
}

let token = "";
let whenSignedOut: (why: string) => void = () => {};
let whenClosed: () => void = () => {};

export function listen(signedOut: (why: string) => void, closed: () => void) {
  whenSignedOut = signedOut;
  whenClosed = closed;
}

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: { "Content-Type": "application/json", "X-CSRF-Token": token },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "The dashboard has stopped. Run pv dashboard in a terminal to start it again.");
  }
  const data = await response.json().catch(() => ({}));
  if (response.ok) return data as T;
  const message = [data.error, ...(data.details ?? []).slice(0, 1)].filter(Boolean).join(" ") || "That did not work.";
  if (data.error === "dashboard_session_required") whenClosed();
  else if (data.error === "not_logged_in") {
    whenSignedOut("");
    throw new ApiError(401, "You are signed out.");
  }
  else if (data.recovery === "session") whenSignedOut(message);
  throw new ApiError(response.status, message, data.needs === "password");
}

export const get = <T,>(path: string) => api<T>("GET", path);
export const post = <T,>(path: string, body: object = {}) => api<T>("POST", path, body);

/** `/api-keys/atlas/.env/KEY`: the slashes stay, because the name is made of them. */
export const at = (kind: string, name: string, rest = "") =>
  `/${kind}/${name.split("/").map(encodeURIComponent).join("/")}${rest}`;

let opening: Promise<void> | null = null;

/** `pv dashboard` puts a one-time code behind the # of the address. Trade it for the cookie. */
export function openWithCode(): Promise<void> {
  opening ??= (async () => {
    const code = location.hash.slice(1);
    if (!code) return;
    history.replaceState(null, "", location.pathname);
    await fetch("/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: code }),
    });
  })();
  return opening;
}

export async function begin(refresh = false): Promise<Start> {
  const start = await get<Start>(`/bootstrap${refresh ? "?refresh=1" : ""}`);
  token = start.csrf_token;
  const over = start.entries_recovery ?? start.api_keys_recovery;
  if (over) {
    whenSignedOut(start.entries_error ?? start.api_keys_error ?? "");
    throw new ApiError(401, "Your login has ended.");
  }
  return start;
}

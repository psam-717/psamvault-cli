import type { Cell, Mode, Rule, Tool } from "@/state/api";

/** The six things an agent can do with a secret, in the order of the permissions table. */
export const TOOLS: { id: Tool; label: string; can: (name: string) => string }[] = [
  { id: "use_credential", label: "Web request", can: (name) => `use ${name} in a web request` },
  { id: "browser_login", label: "Sign in", can: (name) => `sign in to ${name}` },
  { id: "verify_api_key", label: "Check", can: (name) => `check that ${name} works` },
  { id: "run_with_credential", label: "Run a command", can: (name) => `run a command with ${name}` },
  { id: "export_key_to_env_file", label: ".env file", can: (name) => `write ${name} to a .env file` },
  { id: "export_key_to_mcp_config", label: "Agent settings", can: (name) => `write ${name} to agent settings` },
];

export const MODES: { id: Mode; label: string; text: string }[] = [
  { id: "standard", label: "Standard", text: "Web requests, sign-ins and checks work. Anything else needs your yes." },
  { id: "enforce", label: "Only what I allow", text: "Everything is blocked until you allow it below." },
  { id: "audit", label: "Allow and record", text: "Nothing is blocked. Each use shows in Activity." },
  { id: "off", label: "Don't check", text: "Nothing is blocked and the list below is ignored." },
];

export const open = (cell: Cell) => cell !== "blocked";

export function reach(rule: Rule | undefined): string {
  if (!rule) return "";
  const count = TOOLS.filter((tool) => open(rule.tools[tool.id])).length;
  return count === TOOLS.length ? "Full" : count ? "Limited" : "None";
}

export function reachInWords(rule: Rule | undefined, secret: string): string {
  if (!rule) return "";
  const ways = TOOLS.filter((tool) => open(rule.tools[tool.id])).map((tool) => tool.can("it"));
  if (!ways.length) return "No agent can use this.";
  const list = new Intl.ListFormat("en", { type: "conjunction" }).format(ways);
  return `An agent can ${list}. It never sees the ${secret} itself.`;
}

const day = (moment: Date) => new Date(moment.getFullYear(), moment.getMonth(), moment.getDate()).getTime();

/** "Today, 13:20", in the time of this computer. */
export function when(iso: string | null): string {
  if (!iso) return "";
  const moment = new Date(iso);
  const days = Math.round((day(new Date()) - day(moment)) / 86_400_000);
  const time = moment.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  const date = days === 0 ? "Today" : days === 1 ? "Yesterday" : shortDate(moment);
  return `${date}, ${time}`;
}

export function shortDate(moment: Date | string): string {
  const date = typeof moment === "string" ? new Date(`${moment.slice(0, 10)}T12:00:00`) : moment;
  if (Number.isNaN(date.getTime())) return "";
  const year = date.getFullYear() === new Date().getFullYear() ? undefined : "numeric";
  return date.toLocaleDateString("en-GB", { day: "numeric", month: "short", year });
}

export function ago(iso: string): string {
  const seconds = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  const [count, unit] = seconds < 60 ? [seconds, "second"] : seconds < 3600 ? [Math.round(seconds / 60), "minute"]
    : seconds < 86_400 ? [Math.round(seconds / 3600), "hour"] : [Math.round(seconds / 86_400), "day"];
  return `${count} ${unit}${count === 1 ? "" : "s"} ago`;
}

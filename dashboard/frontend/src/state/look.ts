import { api, get } from "./api";

export type Set = "A" | "B" | "C" | "D";
export type Look = { mode: "dark" | "light" | "system"; dark: Set; light: Set };

export const SETS: [Set, string][] = [
  ["A", "Graphite and cobalt"],
  ["B", "Midnight and gold"],
  ["C", "Plum and coral"],
  ["D", "Black and white"],
];
export const FIRST: Look = { mode: "dark", dark: "B", light: "B" };
const STORED = "psamvault-look";

const systemDark = () => matchMedia("(prefers-color-scheme: dark)").matches;
export const shade = (look: Look) => (look.mode === "system" ? (systemDark() ? "dark" : "light") : look.mode);

export function wear(look: Look) {
  const now = shade(look);
  document.documentElement.className = `p${look[now]} ${now}`;
  try {
    localStorage.setItem(STORED, JSON.stringify(look));
  } catch {
    // Private windows can refuse. The choice is kept in a file as well.
  }
}

/** Runs before the first paint, so the page does not flash in another theme. */
export const EARLY = `try{var l=JSON.parse(localStorage.getItem("${STORED}"));if(l){var d=l.mode=="system"?matchMedia("(prefers-color-scheme: dark)").matches:l.mode=="dark";document.documentElement.className="p"+(d?l.dark:l.light)+(d?" dark":" light")}}catch(e){}`;

export const readLook = () => get<Look>("/look");
export const saveLook = (look: Look) => api<Look>("PUT", "/look", look);

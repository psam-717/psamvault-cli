"use client";

import { useState, type ReactNode } from "react";
import { type Item, SecretField, SecretPage } from "@/ui/secret-page";
import { api, at, post, type Site } from "@/state/api";
import { useVault } from "@/state/vault";

const WORDS = {
  title: "Passwords", search: "Search passwords", add: "Add password", name: "Site", second: "Username",
  secret: "Password", noun: "password", empty: "No passwords yet. Add your first one.",
};

export default function Passwords() {
  const { sites, setSites } = useVault();
  const items = sites.map((site): Item => ({
    name: site.site_name, title: site.site_name, second: site.username_hint === "—" ? "" : site.username_hint,
    updated: site.updated_at, notes: site.has_notes, url: site.login_url,
  }));
  const keep = (row: Site) => setSites((rows) => [row, ...rows.filter((site) => site.site_name !== row.site_name)]);

  return (
    <SecretPage
      words={WORDS} items={items} kind="entries" secretField="password"
      form={(item, notes) => <Fields item={item} notes={notes} />}
      forget={(name) => setSites((rows) => rows.filter((site) => site.site_name !== name))}
      save={async ({ secret, ...typed }, item) => {
        if (item) keep(await api<Site>("PATCH", at("entries", item.name), { ...typed, password: secret }));
        else {
          const name = typed.site_name.trim().toLowerCase();
          if (sites.some((site) => site.site_name.toLowerCase() === name)) throw new Error(`${name} is already saved. Open it to change it.`);
          keep(await post<Site>("/entries", { ...typed, site_name: name, password: secret }));
          return name;
        }
        return item.name;
      }}
    />
  );
}

const LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const SMALL = "abcdefghijkmnopqrstuvwxyz";
const DIGITS = "23456789";
const SYMBOLS = "!@^*-_=+:,.";

/** An unbiased pick: numbers past the last full round are drawn again. */
function pick(from: string): string {
  const limit = 2 ** 32 - (2 ** 32 % from.length);
  for (;;) {
    const [number] = crypto.getRandomValues(new Uint32Array(1));
    if (number < limit) return from[number % from.length];
  }
}

function makePassword(length: number, symbols: boolean): string {
  const groups = [LETTERS, SMALL, DIGITS, ...(symbols ? [SYMBOLS] : [])];
  for (;;) {
    const made = Array.from({ length }, () => pick(groups.join(""))).join("");
    if (groups.every((group) => [...made].some((letter) => group.includes(letter)))) return made;
  }
}

function Fields({ item, notes }: { item: Item | null; notes: ReactNode }) {
  const [secret, setSecret] = useState("");
  const [length, setLength] = useState(20);
  const [symbols, setSymbols] = useState(true);
  return (
    <>
      {!item && <label className="lab">Site<input className="in" name="site_name" placeholder="github.com" required autoComplete="off" autoCapitalize="none" spellCheck={false} /></label>}
      <label className="lab">Username<input className="in" name="username" defaultValue={item?.second} required={!item} autoComplete="off" autoCapitalize="none" spellCheck={false} /></label>
      <SecretField label="Password" old={Boolean(item)} value={secret} change={setSecret} />
      <div className="stack">
        <label className="lab">Length: {length}<input type="range" min={12} max={48} value={length} onChange={(event) => setLength(Number(event.target.value))} /></label>
        <label className="tick"><input type="checkbox" checked={symbols} onChange={(event) => setSymbols(event.target.checked)} />Include symbols</label>
        <button type="button" className="btn sm" onClick={() => setSecret(makePassword(length, symbols))}>Generate a password</button>
      </div>
      <label className="lab">Sign-in page (optional)<input className="in" name="login_url" type="url" defaultValue={item?.url} placeholder="https://github.com/login" autoComplete="off" /></label>
      {notes}
    </>
  );
}

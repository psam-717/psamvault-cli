"use client";

import { useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldLabel, FieldTitle } from "@/components/ui/field";
import { Slider } from "@/components/ui/slider";
import { Line } from "@/ui/bits";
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
      words={WORDS} items={items} kind="entries" secretField="password" initially={5}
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
      {!item && <Line label="Site" name="site_name" placeholder="github.com" required />}
      <Line label="Username" name="username" defaultValue={item?.second} required={!item} />
      <SecretField label="Password" old={Boolean(item)} value={secret} change={setSecret} />
      <div className="grid gap-3 rounded-2xl border p-3">
        <Field>
          <FieldTitle id="length">Length: {length}</FieldTitle>
          <Slider aria-labelledby="length" min={12} max={48} value={[length]} onValueChange={(value) => setLength([value].flat()[0])} />
        </Field>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Field orientation="horizontal" className="w-auto">
            <Checkbox id="symbols" checked={symbols} onCheckedChange={setSymbols} />
            <FieldLabel htmlFor="symbols">Include symbols</FieldLabel>
          </Field>
          <Button variant="outline" size="sm" onClick={() => setSecret(makePassword(length, symbols))}>Generate a password</Button>
        </div>
      </div>
      <Line label="Sign-in page (optional)" name="login_url" type="url" defaultValue={item?.url} placeholder="https://github.com/login" />
      {notes}
    </>
  );
}

"use client";

import { useEffect, useRef, useState } from "react";
import { Icon } from "@/ui/icon";
import { type Item, SecretField, SecretPage } from "@/ui/secret-page";
import { api, at, post, type Key } from "@/state/api";
import { useVault } from "@/state/vault";

const WORDS = {
  title: "API keys", search: "Search API keys", add: "Add key", name: "Name", second: "Service",
  secret: "Key", noun: "key", empty: "No keys yet. Add one, or ask an agent to protect a project's .env file.",
};
const NO_NAME = "(unscoped)";

type Scope = { id: string; label: string; help?: string; under?: boolean; has: (key: Key) => boolean };

const standalone = (key: Key) => !key.project;
const unnamed = (key: Key) => Boolean(key.project?.startsWith(NO_NAME));
const project = (key: Key) => !standalone(key) && !unnamed(key);

function scopesOf(keys: Key[]): Scope[] {
  const projects = [...new Set(keys.filter(project).map((key) => key.project!))].sort((a, b) => a.localeCompare(b));
  return [
    { id: "all", label: "All keys", has: () => true },
    { id: "standalone", label: "Standalone", help: "Saved on their own, not tied to a project", has: standalone },
    { id: "project", label: "Project keys", help: "Saved from a project you named", has: project },
    ...projects.map((name): Scope => ({ id: `project:${name}`, label: name, under: true, has: (key) => key.project === name })),
    { id: "unnamed", label: "No project name", help: "Found in a .env file without naming its project", has: unnamed },
  ];
}

function under(key: Key): string {
  if (standalone(key)) return "";
  const from = unnamed(key) ? "No project name" : `${key.project} project`;
  const file = key.source && key.source !== ".env" ? `, ${key.source}` : "";
  return `${from}${file}${key.stale ? " (old copy)" : ""}`;
}

export default function Keys() {
  const { keys, setKeys } = useVault();
  const [chosen, setChosen] = useState("all");
  const scopes = scopesOf(keys);
  const scope = scopes.find((one) => one.id === chosen) ?? scopes[0];
  const items = keys.filter(scope.has).map((key): Item => ({
    name: key.name, title: key.key_name, under: under(key), second: key.service_hint === "—" ? "" : key.service_hint,
    updated: key.updated_at, notes: key.has_notes,
  }));
  const keep = (row: Key) => setKeys((rows) => [row, ...rows.filter((key) => key.name !== row.name)]);

  return (
    <SecretPage
      words={WORDS} items={items} kind="api-keys" secretField="api_key"
      filter={<Scopes scopes={scopes} scope={scope} keys={keys} choose={setChosen} />}
      filtered={scope.id !== "all"} clearFilter={() => setChosen("all")}
      forget={(name) => setKeys((rows) => rows.filter((key) => key.name !== name))}
      form={(item, notes) => (
        <>
          {!item && <label className="lab">Name<input className="in" name="name" required autoComplete="off" autoCapitalize="none" spellCheck={false} /></label>}
          <label className="lab">Service<input className="in" name="service" defaultValue={item?.second} placeholder="OpenAI" required={!item} autoComplete="off" /></label>
          {!item && <label className="lab">Project (optional)<input className="in" name="project" defaultValue={scope.under ? scope.label : ""} placeholder="Leave empty for a standalone key" autoComplete="off" autoCapitalize="none" spellCheck={false} /></label>}
          <SecretField label="Key" old={Boolean(item)} />
          {notes}
        </>
      )}
      save={async ({ secret, project: folder, name, ...typed }, item) => {
        if (item) {
          keep(await api<Key>("PATCH", at("api-keys", item.name), { ...typed, api_key: secret }));
          return item.name;
        }
        const full = (folder?.trim() ? `${folder.trim()}/.env/${name.trim()}` : name.trim()).toLowerCase();
        if (keys.some((key) => key.name.toLowerCase() === full)) throw new Error(`${name.trim()} is already saved there. Open it to change it.`);
        const row = await post<Key>("/api-keys", { ...typed, name: full, api_key: secret });
        keep(row);
        setChosen("all");
        return row.name;
      }}
    />
  );
}

function Scopes({ scopes, scope, keys, choose }: { scopes: Scope[]; scope: Scope; keys: Key[]; choose: (id: string) => void }) {
  const [open, setOpen] = useState(false);
  const holder = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    holder.current?.querySelector<HTMLElement>("[aria-checked=true]")?.focus();
    const outside = (event: PointerEvent) => {
      if (event.target instanceof Node && !holder.current?.contains(event.target)) setOpen(false);
    };
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [open]);

  const shut = () => { setOpen(false); button.current?.focus(); };
  const move = (event: React.KeyboardEvent) => {
    if (event.key === "Escape" && open) return shut();
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (!step || !open) return;
    event.preventDefault();
    const choices = [...holder.current!.querySelectorAll<HTMLElement>("[role=radio]")];
    const now = choices.indexOf(document.activeElement as HTMLElement);
    choices[(now + step + choices.length) % choices.length].focus();
  };

  return (
    <div className="holder" ref={holder} onKeyDown={move}>
      <button type="button" className="btn" ref={button} aria-expanded={open} aria-controls="scopes" onClick={() => setOpen(!open)}>
        <Icon name="filter" />{scope.under ? `${scope.label} project` : scope.label}
        <span className="mut">{keys.filter(scope.has).length}</span><Icon name="down" />
      </button>
      {open && (
        <div className="pop" id="scopes" role="radiogroup" aria-label="Which keys to show">
          {scopes.map((one) => (
            <button
              type="button" key={one.id} role="radio" aria-checked={one.id === scope.id} tabIndex={one.id === scope.id ? 0 : -1}
              className={`pick${one.under ? " under" : ""}`} onClick={() => { choose(one.id); shut(); }}
            >
              <Icon name="tick" /><b>{one.label}</b><span className="n">{keys.filter(one.has).length}</span>
              {one.help && <small>{one.help}</small>}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

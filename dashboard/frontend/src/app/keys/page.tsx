"use client";

import { ChevronDown, ListFilter } from "lucide-react";
import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { cn } from "@/lib/utils";
import { Line } from "@/ui/bits";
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
      words={WORDS} items={items} kind="api-keys" secretField="api_key" initially={5}
      filter={<Scopes scopes={scopes} scope={scope} keys={keys} choose={setChosen} />}
      filtered={scope.id !== "all"} clearFilter={() => setChosen("all")}
      forget={(name) => setKeys((rows) => rows.filter((key) => key.name !== name))}
      form={(item, notes) => (
        <>
          {!item && <Line label="Name" name="name" required />}
          <Line label="Service" name="service" defaultValue={item?.second} placeholder="OpenAI" required={!item} />
          {!item && <Line label="Project (optional)" name="project" defaultValue={scope.under ? scope.label : ""} placeholder="Leave empty for a standalone key" />}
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
  const count = (one: Scope) => keys.filter(one.has).length;
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger render={<Button variant="outline" className="justify-self-start" />}>
        <ListFilter data-icon="inline-start" />{scope.under ? `${scope.label} project` : scope.label}
        <Badge variant="secondary">{count(scope)}</Badge><ChevronDown data-icon="inline-end" />
      </PopoverTrigger>
      <PopoverContent align="start" className="max-h-(--available-height) w-80 overflow-y-auto p-2">
        <RadioGroup aria-label="Which keys to show" className="gap-0.5" value={scope.id} onValueChange={(id) => choose(String(id))}>
          {scopes.map((one) => (
            // The arrow keys also choose, and have a click with no count. Only a real click or Enter closes.
            <Label
              key={one.id} className={cn("items-start gap-3 rounded-xl px-3 py-2 leading-snug hover:bg-muted", one.under && "pl-10")}
              onClick={(event) => { if (event.detail) setOpen(false); }}
              onKeyDown={(event) => { if (event.key === "Enter") setOpen(false); }}
            >
              <RadioGroupItem value={one.id} className="mt-0.5" />
              <span className="flex-1 wrap-anywhere">{one.label}{one.help && <span className="block text-xs font-normal text-muted-foreground">{one.help}</span>}</span>
              <span className="text-xs text-muted-foreground tabular-nums">{count(one)}</span>
            </Label>
          ))}
        </RadioGroup>
      </PopoverContent>
    </Popover>
  );
}

"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, at, post, type Rule } from "@/state/api";
import { useVault } from "@/state/vault";
import { Icon } from "./icon";
import { answersOf, type Answers } from "./question";
import { reach, reachInWords, shortDate } from "./words";

/** One saved password, key or note, without anything secret in it. */
export type Item = { name: string; title: string; under?: string; second: string; updated: string; notes: boolean; url?: string };

export type Words = {
  title: string; search: string; add: string; name: string; second: string; secret: string; noun: string; empty: string;
};

type Props = {
  words: Words;
  items: Item[];
  /** `entries`, `api-keys` or `notes`: the part of the address the server knows it by. */
  kind: "entries" | "api-keys" | "notes";
  secretField: "password" | "api_key" | "content";
  /** Shown between the heading and the table. */
  filter?: ReactNode;
  filtered?: boolean;
  clearFilter?: () => void;
  form: (item: Item | null, notes: ReactNode) => ReactNode;
  save: (typed: Answers, item: Item | null) => Promise<string>;
  forget: (name: string) => void;
};

export function SecretPage({ words, items, kind, secretField, filter, filtered, clearFilter, form, save, forget }: Props) {
  const { policy, ask, say, attempt, loadPolicy } = useVault();
  const [query, setQuery] = useState("");
  const [chosen, setChosen] = useState<string | null>(null);
  const [editing, setEditing] = useState<"new" | "old" | null>(null);
  const item = items.find((one) => one.name === chosen) ?? null;
  const hasRules = kind !== "notes";

  const rules = useMemo(() => {
    const wanted = kind === "entries" ? "site" : "key";
    return new Map((policy?.items ?? []).filter((rule) => rule.kind === wanted).map((rule) => [rule.name, rule]));
  }, [policy, kind]);

  const shown = useMemo(() => {
    const text = query.trim().toLowerCase();
    return items
      .filter((one) => `${one.name} ${one.second}`.toLowerCase().includes(text))
      .sort((a, b) => a.title.localeCompare(b.title));
  }, [items, query]);

  const close = () => { setChosen(null); setEditing(null); };
  const view = (name: string) => { setChosen(name); setEditing(null); };
  const update = (name: string) => { setChosen(name); setEditing("old"); };

  const remove = (one: Item) => ask({
    title: `Delete ${one.title}?`,
    text: hasRules ? "It is removed from your vault with its agent permissions. This can't be undone." : "It is removed from your vault. This can't be undone.",
    ok: "Delete",
    tone: "bad",
    run: async () => {
      const done = await api<{ policy?: string | null }>("DELETE", at(kind, one.name));
      forget(one.name);
      close();
      say(done.policy?.startsWith("!") ? done.policy.slice(2) : `Deleted ${one.title}`);
      if (hasRules) attempt(loadPolicy);
    },
  });

  const wide = !item && !editing;
  return (
    <>
      <header className="head">
        <h1>{words.title}</h1>
        <div className="wrap">
          <input className="in" id="search" type="search" aria-label={words.search} placeholder={words.search} value={query} onChange={(event) => setQuery(event.target.value)} />
          <button type="button" className="btn pri" onClick={() => { setChosen(null); setEditing("new"); }}><Icon name="plus" />{words.add}</button>
        </div>
      </header>
      <Notices />
      {filter}
      <div className="split">
        <section className="scroll" aria-label={words.title}>
          <table className="t">
            <thead>
              <tr>
                <th scope="col" style={{ width: "36%" }}>{words.name}</th>
                <th scope="col">{words.second}</th>
                {hasRules && wide && <th scope="col" className="hide2">Agent access</th>}
                {wide && <th scope="col" className="hide">Updated</th>}
                <th scope="col" className="acts" style={{ width: 126 }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((one) => (
                <tr key={one.name} className={one.name === chosen ? "sel" : undefined}>
                  <th scope="row">
                    <button type="button" className="row" onClick={() => view(one.name)}>{one.title}{one.under && <span className="sub">{one.under}</span>}</button>
                  </th>
                  <td>{one.second}</td>
                  {hasRules && wide && <td className="mut hide2">{reach(rules.get(one.name))}</td>}
                  {wide && <td className="mut hide">{shortDate(one.updated) || "Today"}</td>}
                  <td className="acts">
                    <button type="button" className="ib" title="View" aria-label={`View ${one.title}`} onClick={() => view(one.name)}><Icon name="view" /></button>
                    <button type="button" className="ib" title="Update" aria-label={`Update ${one.title}`} onClick={() => update(one.name)}><Icon name="edit" /></button>
                    <button type="button" className="ib del" title="Delete" aria-label={`Delete ${one.title}`} onClick={() => remove(one)}><Icon name="bin" /></button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!shown.length && (
            <p className="mut none">
              {query ? `Nothing here matches “${query}”. ` : filtered ? "Nothing here. " : words.empty}
              {(query || filtered) && <button type="button" className="btn sm" onClick={() => { setQuery(""); clearFilter?.(); }}>Show everything</button>}
            </p>
          )}
        </section>
        {editing ? (
          <Editor key={`${editing} ${chosen}`} {...{ words, kind, form, save }} item={editing === "old" ? item : null} close={close} saved={(name) => { setEditing(null); setChosen(name); if (hasRules) attempt(loadPolicy); }} />
        ) : item && (
          <Details key={item.name} {...{ words, kind, item, secretField }} rule={rules.get(item.name)} close={close} edit={() => setEditing("old")} remove={() => remove(item)} />
        )}
      </div>
    </>
  );
}

function Notices() {
  const { agents } = useVault();
  const trouble = (agents ?? []).filter((agent) => agent.status === "attention" || agent.status === "silent");
  if (!trouble.length) return null;
  return (
    <div className="note w">
      <Icon name="warn" className="wa" />
      <span>{trouble.length === 1 ? trouble[0].fix : `${trouble.length} agents need a look.`}</span>
      <Link className="btn sm" href="/agents">See agents</Link>
    </div>
  );
}

type DetailsProps = Pick<Props, "words" | "kind" | "secretField"> & {
  item: Item; rule: Rule | undefined; close: () => void; edit: () => void; remove: () => void;
};

function Details({ words, kind, secretField, item, rule, close, edit, remove }: DetailsProps) {
  const { attempt, say, ask, policy } = useVault();
  const [secret, setSecret] = useState<string | null>(null);
  const [notes, setNotes] = useState<string | null>(null);
  const [opening, setOpening] = useState(false);
  const panel = useRef<HTMLElement>(null);

  // On a narrow screen the panel is below the table.
  useEffect(() => { panel.current?.scrollIntoView({ block: "nearest" }); }, []);

  const reveal = async () => (await post<Record<string, string>>(at(kind, item.name, "/reveal")))[secretField] ?? "";
  const copy = () => attempt(async () => {
    await navigator.clipboard.writeText(secret ?? (await reveal()));
    say(`Copied the ${words.noun}`);
  });
  const signIn = () => attempt(async () => {
    setOpening(true);
    say(`Opening a browser window for ${item.title}…`);
    try {
      const { hint } = await post<{ hint: string }>(at(kind, item.name, "/open"));
      say(hint || `Signed in to ${item.title}`);
    } finally {
      setOpening(false);
    }
  });
  const once = () => ask({
    title: `Let an agent see ${item.title} once?`,
    text: `For the next ${Math.round((policy?.approval_seconds ?? 120) / 60) || 1} minutes, one agent can read it in plain text, one time. Do this only if nothing else works.`,
    fields: [{ id: "password", label: "Login password", type: "password" }],
    ok: "Allow once",
    run: async ({ password }) => {
      await post("/approve", { entry: item.name, password });
      say(`One agent may read ${item.title} once`);
    },
  });

  return (
    <aside className="side" aria-label={item.title} ref={panel}>
      <div className="top">
        <h2>{item.title}{item.under && <span className="sub">{item.under}</span>}</h2>
        <button type="button" className="ib" onClick={close} aria-label="Close details" title="Close"><Icon name="close" /></button>
      </div>
      {item.second && <div><span className="mut">{words.second}</span><br />{item.second}</div>}
      {item.url && <div style={{ overflowWrap: "anywhere" }}><span className="mut">Sign-in page</span><br />{item.url}</div>}
      <div className="stack">
        <span className="mut">{words.secret}</span>
        <span className="mono secret">{secret ?? "•".repeat(14)}</span>
        <div className="wrap">
          <button type="button" className="btn sm" onClick={() => (secret === null ? attempt(async () => setSecret(await reveal())) : setSecret(null))}>{secret === null ? "Show" : "Hide"}</button>
          <button type="button" className="btn sm" onClick={copy}>Copy</button>
          {kind === "entries" && <button type="button" className="btn sm" disabled={opening} onClick={signIn}>Open and sign in</button>}
        </div>
      </div>
      {item.notes && (
        <div className="part">
          <span className="mut">Notes</span>
          {notes === null
            ? <div><button type="button" className="btn sm" onClick={() => attempt(async () => setNotes((await post<{ notes: string }>(at(kind, item.name, "/notes"))).notes))}>Show notes</button></div>
            : <span className="secret">{notes}</span>}
        </div>
      )}
      <div className="part">
        <strong>Agent access</strong>
        <p className="mut">{kind === "notes" ? "Agents have no way to use a note." : reachInWords(rule, words.noun)}</p>
        <div className="wrap">
          {kind !== "notes" && <Link className="btn sm" href={`/permissions?for=${encodeURIComponent(item.name)}`}>Change access</Link>}
          <button type="button" className="btn sm" onClick={once}>Let an agent see it once</button>
        </div>
      </div>
      <div className="part wrap">
        <button type="button" className="btn sm" onClick={edit}>Update</button>
        <button type="button" className="btn sm bad" onClick={remove}>Delete</button>
      </div>
    </aside>
  );
}

type EditorProps = Pick<Props, "words" | "kind" | "form" | "save"> & { item: Item | null; close: () => void; saved: (name: string) => void };

function Editor({ words, kind, form, save, item, close, saved }: EditorProps) {
  const { attempt, say } = useVault();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [notes, setNotes] = useState<string | null>(item?.notes ? null : "");
  const first = useRef<HTMLFormElement>(null);

  useEffect(() => {
    first.current?.querySelector<HTMLElement>("input:not(:disabled), textarea")?.focus();
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const name = await save(await answersOf(event.currentTarget), item);
      say(`Saved ${item?.title ?? (kind === "api-keys" ? name.split("/").at(-1) : name)}`);
      saved(name);
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "That did not work.");
      setBusy(false);
    }
  }

  // Notes that are not shown are not sent either, so saving cannot empty them.
  const notesField = notes === null ? (
    <div className="stack">
      <span className="lab">Notes</span>
      <div><button type="button" className="btn sm" onClick={() => attempt(async () => setNotes((await post<{ notes: string }>(at(kind, item!.name, "/notes"))).notes))}>Show notes to change them</button></div>
    </div>
  ) : <label className="lab">Notes (optional)<textarea className="in" name="notes" rows={3} defaultValue={notes} /></label>;

  return (
    <form className="side" ref={first} onSubmit={submit} onKeyDown={(event) => { if (event.key === "Escape") close(); }}>
      <h2>{item ? `Update ${item.title}` : words.add}</h2>
      {form(item, notesField)}
      {error && <p className="er" role="alert">{error}</p>}
      <div className="wrap">
        <button type="submit" className="btn pri" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
        <button type="button" className="btn" onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

/** The secret of an entry. Empty when updating means "keep the current one". */
export function SecretField({ label, old, rows = 2, value, change }: { label: string; old: boolean; rows?: number; value?: string; change?: (text: string) => void }) {
  return (
    <label className="lab">
      {label}
      <textarea
        className="in mono" name="secret" rows={rows} required={!old} spellCheck={false} autoComplete="off" autoCapitalize="none"
        placeholder={old ? "Leave empty to keep the current one" : undefined}
        {...(change ? { value, onChange: (event) => change(event.target.value) } : {})}
      />
    </label>
  );
}

"use client";

import Link from "next/link";
import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import { api, at, post, type Rule } from "@/state/api";
import { useVault } from "@/state/vault";
import { Dialog, DialogBody, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "./dialog";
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
  const [open, setOpen] = useState(false);
  // What the dialog shows. It stays while the dialog fades out.
  const [shows, setShows] = useState<{ what: "view" | "update" | "add"; item: Item | null }>({ what: "add", item: null });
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

  const show = (what: "view" | "update" | "add", item: Item | null = null) => { setShows({ what, item }); setOpen(true); };
  const close = () => setOpen(false);

  const remove = (one: Item) => {
    close();
    ask({
      title: `Delete ${one.title}?`,
      text: hasRules ? "It is removed from your vault with its agent permissions. This can’t be undone." : "It is removed from your vault. This can’t be undone.",
      ok: "Delete",
      tone: "bad",
      run: async () => {
        const done = await api<{ policy?: string | null }>("DELETE", at(kind, one.name));
        forget(one.name);
        say(done.policy?.startsWith("!") ? done.policy.slice(2) : `Deleted ${one.title}`);
        if (hasRules) attempt(loadPolicy);
      },
    });
  };

  return (
    <>
      <header className="head">
        <h1>{words.title}</h1>
        <div className="wrap">
          <input className="in" id="search" type="search" aria-label={words.search} placeholder={words.search} value={query} onChange={(event) => setQuery(event.target.value)} />
          <button type="button" className="btn pri" onClick={() => show("add")}><Icon name="plus" />{words.add}</button>
        </div>
      </header>
      <Notices />
      {filter}
      <section className="scroll" aria-label={words.title}>
        <table className="t">
          <thead>
            <tr>
              <th scope="col" style={{ width: "36%" }}>{words.name}</th>
              <th scope="col">{words.second}</th>
              {hasRules && <th scope="col" className="hide2">Agent access</th>}
              <th scope="col" className="hide">Updated</th>
              <th scope="col" className="acts" style={{ width: 126 }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((one) => (
              <tr key={one.name}>
                <th scope="row">
                  <button type="button" className="row" onClick={() => show("view", one)}>{one.title}{one.under && <span className="sub">{one.under}</span>}</button>
                </th>
                <td>{one.second}</td>
                {hasRules && <td className="mut hide2">{reach(rules.get(one.name))}</td>}
                <td className="mut hide">{shortDate(one.updated) || "Today"}</td>
                <td className="acts">
                  <button type="button" className="ib" title="View" aria-label={`View ${one.title}`} onClick={() => show("view", one)}><Icon name="view" /></button>
                  <button type="button" className="ib" title="Update" aria-label={`Update ${one.title}`} onClick={() => show("update", one)}><Icon name="edit" /></button>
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
      {/* A click beside a half-filled form must not throw it away. */}
      <Dialog open={open} onOpenChange={setOpen} disablePointerDismissal={shows.what !== "view"}>
        <DialogContent>
          {shows.what === "view" && shows.item ? (
            <Details {...{ words, kind, secretField, close }} item={shows.item} rule={rules.get(shows.item.name)} edit={() => show("update", shows.item)} remove={() => remove(shows.item!)} />
          ) : (
            <Editor {...{ words, kind, form, save }} item={shows.item} saved={() => { close(); if (hasRules) attempt(loadPolicy); }} />
          )}
        </DialogContent>
      </Dialog>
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
  const once = () => {
    close();
    ask({
      title: `Let an agent see ${item.title} once?`,
      text: `For the next ${Math.round((policy?.approval_seconds ?? 120) / 60) || 1} minutes, one agent can read it in plain text, one time. Do this only if nothing else works.`,
      fields: [{ id: "password", label: "Login password", type: "password" }],
      ok: "Allow once",
      run: async ({ password }) => {
        await post("/approve", { entry: item.name, password });
        say(`One agent may read ${item.title} once`);
      },
    });
  };

  return (
    <>
      <DialogHeader>
        <DialogTitle>{item.title}</DialogTitle>
        {item.under && <DialogDescription>{item.under}</DialogDescription>}
      </DialogHeader>
      <DialogBody>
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
      </DialogBody>
      <DialogFooter>
        <button type="button" className="btn bad" onClick={remove}>Delete</button>
        <button type="button" className="btn" onClick={edit}>Update</button>
      </DialogFooter>
    </>
  );
}

type EditorProps = Pick<Props, "words" | "kind" | "form" | "save"> & { item: Item | null; saved: () => void };

function Editor({ words, kind, form, save, item, saved }: EditorProps) {
  const { attempt, say } = useVault();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [notes, setNotes] = useState<string | null>(item?.notes ? null : "");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const name = await save(await answersOf(event.currentTarget), item);
      say(`Saved ${item?.title ?? (kind === "api-keys" ? name.split("/").at(-1) : name)}`);
      saved();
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
    <form onSubmit={submit}>
      <DialogHeader><DialogTitle>{item ? `Update ${item.title}` : words.add}</DialogTitle></DialogHeader>
      <DialogBody>
        {form(item, notesField)}
        {error && <p className="er" role="alert">{error}</p>}
      </DialogBody>
      <DialogFooter>
        <DialogClose>Cancel</DialogClose>
        <button type="submit" className="btn pri" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
      </DialogFooter>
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

"use client";

import { ChevronDown, Eye, Pencil, Plus, Trash2 } from "lucide-react";
import { useId, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Empty, EmptyContent, EmptyDescription } from "@/components/ui/empty";
import { Field, FieldError, FieldGroup, FieldLabel, FieldTitle } from "@/components/ui/field";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api, at, post, type Rule } from "@/state/api";
import { useVault } from "@/state/vault";
import { IconButton, LinkButton, Notice, Search } from "./bits";
import { answersOf, DIALOG, MIDDLE, type Answers } from "./question";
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
  /** Show this many rows at first; "See more" then shows every row. */
  initially?: number;
  form: (item: Item | null, notes: ReactNode) => ReactNode;
  save: (typed: Answers, item: Item | null) => Promise<string>;
  forget: (name: string) => void;
};

export function SecretPage({ words, items, kind, secretField, filter, filtered, clearFilter, initially, form, save, forget }: Props) {
  const { policy, ask, say, attempt, loadPolicy } = useVault();
  const [query, setQuery] = useState("");
  const [everything, setEverything] = useState(false);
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
  const visible = initially && !everything ? shown.slice(0, initially) : shown;
  const hidden = shown.length - visible.length;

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
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1>{words.title}</h1>
        <div className="flex w-full flex-wrap gap-2 sm:w-auto">
          <Search label={words.search} value={query} change={setQuery} />
          <Button onClick={() => show("add")}><Plus data-icon="inline-start" />{words.add}</Button>
        </div>
      </header>
      <Notices />
      {filter}
      <section aria-label={words.title} className="overflow-hidden rounded-2xl border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead scope="col" className="pl-4 sm:w-2/5">{words.name}</TableHead>
              <TableHead scope="col" className="hidden sm:table-cell">{words.second}</TableHead>
              {hasRules && <TableHead scope="col" className="hidden lg:table-cell">Agent access</TableHead>}
              <TableHead scope="col" className="hidden lg:table-cell">Updated</TableHead>
              <TableHead scope="col" className="w-0 pr-4 text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {visible.map((one, index) => (
              <TableRow key={one.name} className="row-enter" style={{ animationDelay: `${(index % 5) * 30}ms` }}>
                <TableHead scope="row" className="h-auto py-2 pl-4 whitespace-normal">
                  <button type="button" className="w-full rounded-md py-1 text-left wrap-anywhere outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50" onClick={() => show("view", one)}>
                    {one.title}
                    {one.under && <span className="block text-xs font-normal text-muted-foreground">{one.under}</span>}
                    {one.second && <span className="block text-xs font-normal text-muted-foreground sm:hidden">{one.second}</span>}
                  </button>
                </TableHead>
                <TableCell className="hidden whitespace-normal wrap-anywhere sm:table-cell">{one.second}</TableCell>
                {hasRules && <TableCell className="hidden text-muted-foreground lg:table-cell">{reach(rules.get(one.name))}</TableCell>}
                <TableCell className="hidden text-muted-foreground lg:table-cell">{shortDate(one.updated) || "Today"}</TableCell>
                <TableCell className="py-2 pr-3 text-right">
                  <IconButton label={`View ${one.title}`} tip="View" onClick={() => show("view", one)}><Eye /></IconButton>
                  <IconButton label={`Update ${one.title}`} tip="Update" onClick={() => show("update", one)}><Pencil /></IconButton>
                  <IconButton label={`Delete ${one.title}`} tip="Delete" className="hover:text-destructive" onClick={() => remove(one)}><Trash2 /></IconButton>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {!shown.length && (
          <Empty>
            <EmptyDescription>{query ? `Nothing here matches “${query}”.` : filtered ? "Nothing here." : words.empty}</EmptyDescription>
            {(query || filtered) && <EmptyContent><Button variant="outline" size="sm" onClick={() => { setQuery(""); clearFilter?.(); }}>Show everything</Button></EmptyContent>}
          </Empty>
        )}
        {hidden > 0 && (
          <div className="border-t p-2">
            <Button type="button" variant="ghost" size="sm" className="w-full" onClick={() => setEverything(true)}>
              See more <ChevronDown data-icon="inline-end" />
            </Button>
          </div>
        )}
      </section>
      {/* A click beside a half-filled form must not throw it away. */}
      <Dialog open={open} onOpenChange={setOpen} disablePointerDismissal={shows.what !== "view"}>
        <DialogContent className={DIALOG}>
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
    <Notice action={<LinkButton href="/agents">See agents</LinkButton>}>
      {trouble.length === 1 ? trouble[0].fix : `${trouble.length} agents need a look.`}
    </Notice>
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
      const { hint, install } = await post<{ hint: string; install?: string }>(at(kind, item.name, "/open"));
      if (install) {
        toast.dismiss();
        close();
        return ask({
          title: "Install the browser first",
          text: "psamvault opens sites in its own browser, and that is not on this computer yet. Run this in a terminal. Then choose Open and sign in again.",
          codes: [install], ok: "Done",
        });
      }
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
        <DialogTitle className="pr-8 leading-snug wrap-anywhere">{item.title}</DialogTitle>
        {item.under && <DialogDescription>{item.under}</DialogDescription>}
      </DialogHeader>
      <div className={`${MIDDLE} grid content-start gap-5`}>
        {item.second && <Fact name={words.second}>{item.second}</Fact>}
        {item.url && <Fact name="Sign-in page">{item.url}</Fact>}
        <div className="grid gap-2">
          <Fact name={words.secret}><span data-secret className="mt-1 block max-h-64 overflow-auto rounded-xl bg-muted px-3 py-2 font-mono whitespace-pre-wrap">{secret ?? "•".repeat(14)}</span></Fact>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={() => (secret === null ? attempt(async () => setSecret(await reveal())) : setSecret(null))}>{secret === null ? "Show" : "Hide"}</Button>
            <Button variant="outline" size="sm" onClick={copy}>Copy</Button>
            {kind === "entries" && <Button variant="outline" size="sm" disabled={opening} onClick={signIn}>{opening && <Spinner />}Open and sign in</Button>}
          </div>
        </div>
        {item.notes && (notes === null
          ? <div><Button variant="outline" size="sm" onClick={() => attempt(async () => setNotes((await post<{ notes: string }>(at(kind, item.name, "/notes"))).notes))}>Show notes</Button></div>
          : <Fact name="Notes"><span className="block max-h-64 overflow-auto whitespace-pre-wrap">{notes}</span></Fact>)}
        <Separator />
        <div className="grid gap-2">
          <strong className="font-medium">Agent access</strong>
          <p className="text-muted-foreground">{kind === "notes" ? "Agents have no way to use a note." : reachInWords(rule, words.noun)}</p>
          <div className="flex flex-wrap gap-2">
            {kind !== "notes" && <LinkButton href={`/permissions?for=${encodeURIComponent(item.name)}`}>Change access</LinkButton>}
            <Button variant="outline" size="sm" onClick={once}>Let an agent see it once</Button>
          </div>
        </div>
      </div>
      <DialogFooter>
        <Button variant="destructive" onClick={remove}>Delete</Button>
        <Button onClick={edit}>Update</Button>
      </DialogFooter>
    </>
  );
}

const Fact = ({ name, children }: { name: string; children: ReactNode }) => (
  <div className="wrap-anywhere"><span className="text-muted-foreground">{name}</span><div>{children}</div></div>
);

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
    <Field>
      <FieldTitle>Notes</FieldTitle>
      <div><Button variant="outline" size="sm" onClick={() => attempt(async () => setNotes((await post<{ notes: string }>(at(kind, item!.name, "/notes"))).notes))}>Show notes to change them</Button></div>
    </Field>
  ) : <Area label="Notes (optional)" name="notes" rows={3} defaultValue={notes} />;

  return (
    <form onSubmit={submit} className="contents">
      <DialogHeader><DialogTitle className="pr-8 leading-snug wrap-anywhere">{item ? `Update ${item.title}` : words.add}</DialogTitle></DialogHeader>
      <div className={MIDDLE}>
        <FieldGroup className="gap-5">
          {form(item, notesField)}
        </FieldGroup>
      </div>
      <FieldError>{error}</FieldError>
      <DialogFooter>
        <DialogClose render={<Button variant="outline" />}>Cancel</DialogClose>
        <Button type="submit" disabled={busy}>{busy && <Spinner />}{busy ? "Saving…" : "Save"}</Button>
      </DialogFooter>
    </form>
  );
}

function Area({ label, ...area }: Omit<React.ComponentProps<typeof Textarea>, "id"> & { label: string }) {
  const id = useId();
  return <Field><FieldLabel htmlFor={id}>{label}</FieldLabel><Textarea id={id} {...area} /></Field>;
}

/** The secret of an entry. Empty when updating means "keep the current one". */
export const SecretField = ({ label, old, rows = 2, value, change }: { label: string; old: boolean; rows?: number; value?: string; change?: (text: string) => void }) => (
  <Area
    label={label} className="font-mono" name="secret" rows={rows} required={!old} spellCheck={false} autoComplete="off" autoCapitalize="none"
    placeholder={old ? "Leave empty to keep the current one" : undefined}
    {...(change ? { value, onChange: (event) => change(event.target.value) } : {})}
  />
);

"use client";

import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { FieldDescription, FieldError, FieldGroup } from "@/components/ui/field";
import { Item, ItemContent, ItemDescription, ItemTitle } from "@/components/ui/item";
import { Spinner } from "@/components/ui/spinner";
import { post, type SignedIn } from "@/state/api";
import { useVault } from "@/state/vault";
import { type Blank, BlankLine, Notice } from "./bits";
import { answersOf, type Answers } from "./question";

const username: Blank = { id: "username", label: "Username" };
const twice = (label: string): Blank[] => [
  { id: "password", label, type: "password" },
  { id: "confirm", label: "Type it again", type: "password" },
];

type Way = {
  name: string; when: string; title: string; fields: Blank[]; ok: string; help: string;
  send: (typed: Answers) => Promise<SignedIn>;
};

const WAYS: Way[] = [
  {
    name: "Sign in", when: "You know your password", title: "Sign in", ok: "Sign in",
    fields: [username, { id: "password", label: "Password", type: "password" }],
    help: "Already signed in from a terminal? The dashboard opens by itself.",
    send: (typed) => post("/auth/login", typed),
  },
  {
    name: "Forgot your password", when: "Use a recovery code", title: "Set a new password", ok: "Set password and sign in",
    fields: [username, { id: "recovery_code", label: "Recovery code" }, ...twice("New password")],
    help: "The code is used up. Your saved items stay as they are.",
    send: ({ password, ...typed }) => post("/auth/recover", { ...typed, new_password: password }),
  },
  {
    name: "New or wiped computer", when: "Use your backup", title: "Restore your vault", ok: "Restore and sign in",
    fields: [
      { id: "kit", label: "Kit file (optional)", type: "file", optional: true },
      { id: "username", label: "Username (not needed with a kit file)", optional: true },
      { id: "passphrase", label: "Backup passphrase", type: "password" },
      ...twice("New password"),
    ],
    help: "The new password applies everywhere, so your other computers are signed out. You also get new recovery codes.",
    send: ({ password, ...typed }) =>
      post("/auth/restore", { ...typed, new_password: password, generate_codes: true, replace_session: true }),
  },
  {
    name: "New to psamvault", when: "Create an account", title: "Create an account", ok: "Create account",
    fields: [username, { id: "email", label: "Email", type: "email" }, ...twice("Password")],
    help: "Use at least 8 characters, with a capital letter and a digit. Afterwards, make a backup and recovery codes, so one lost password can't lock you out.",
    send: (typed) => post("/auth/signup", typed),
  },
];

export function SignIn({ why }: { why: string }) {
  const { ask, load } = useVault();
  const [chosen, setChosen] = useState(0);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const way = WAYS[chosen];

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const done = await way.send(await answersOf(event.currentTarget));
      const warn = done.warning ? () => ask({ title: "Your vault is open", text: done.warning!, ok: "Close" }) : undefined;
      if (done.recovery_codes) {
        ask({
          title: "Your new recovery codes",
          text: "Write these down now. Each works once, and they won't be shown again.",
          codes: done.recovery_codes,
          ok: "I've saved them",
          run: async () => warn?.(),
        });
      } else warn?.();
      await load(true);
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "That did not work.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-svh md:grid-cols-[5fr_7fr]">
      <nav aria-label="Ways in" className="flex flex-col justify-between gap-6 border-b bg-sidebar px-4 py-6 text-sidebar-foreground md:border-r md:border-b-0 md:px-10 md:py-10">
        <strong className="px-4 text-lg font-semibold text-sidebar-accent-foreground">psamvault</strong>
        <div className="grid gap-1">
          {WAYS.map((item, index) => (
            <Item
              key={item.name} size="sm"
              className="text-left hover:bg-sidebar-accent focus-visible:ring-sidebar-ring aria-pressed:bg-sidebar-accent aria-pressed:text-sidebar-accent-foreground"
              render={<button type="button" aria-pressed={index === chosen} onClick={() => { setChosen(index); setError(""); }} />}
            >
              <ItemContent>
                <ItemTitle className="text-base">{item.name}</ItemTitle>
                <ItemDescription className="text-sidebar-foreground">{item.when}</ItemDescription>
              </ItemContent>
            </Item>
          ))}
        </div>
        <p className="max-w-[44ch] px-4">Your password is typed on this computer and stays on it. The psamvault server never receives it.</p>
      </nav>
      <main className="grid content-center px-6 py-10 md:px-16">
        <form key={chosen} onSubmit={submit} className="w-full max-w-sm">
          <FieldGroup className="gap-5">
            <h1>{way.title}</h1>
            {why && !error && <Notice>{why}</Notice>}
            {way.fields.map((field, index) => <BlankLine key={field.id} {...field} autoFocus={index === 0} />)}
            <FieldError>{error}</FieldError>
            <Button type="submit" size="lg" disabled={busy}>{busy && <Spinner />}{busy ? "Working…" : way.ok}</Button>
            <FieldDescription>{way.help}</FieldDescription>
          </FieldGroup>
        </form>
      </main>
    </div>
  );
}

"use client";

import { useState, type FormEvent } from "react";
import { post, type SignedIn } from "@/state/api";
import { useVault } from "@/state/vault";
import { answersOf, type Answers, type Field } from "./question";

const username: Field = { id: "username", label: "Username" };
const twice = (label: string): Field[] => [
  { id: "password", label, type: "password" },
  { id: "confirm", label: "Type it again", type: "password" },
];

type Way = {
  name: string; when: string; title: string; fields: Field[]; ok: string; help: string;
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
    <div className="two">
      <nav className="ways" aria-label="Ways in">
        <strong className="brand">psamvault</strong>
        <div>
          {WAYS.map((item, index) => (
            <button type="button" key={item.name} aria-pressed={index === chosen} onClick={() => { setChosen(index); setError(""); }}>
              <strong>{item.name}</strong><span>{item.when}</span>
            </button>
          ))}
        </div>
        <p>Your password is typed on this computer and stays on it. The psamvault server never receives it.</p>
      </nav>
      <main className="gate">
        <form key={chosen} onSubmit={submit}>
          <h1>{way.title}</h1>
          {why && !error && <p className="note w">{why}</p>}
          {way.fields.map((field, index) => (
            <label className="lab" key={field.id}>
              {field.label}
              <input className="in" name={field.id} type={field.type ?? "text"} required={!field.optional} autoComplete="off" autoCapitalize="none" spellCheck={false} autoFocus={index === 0} />
            </label>
          ))}
          {error && <p className="er" role="alert">{error}</p>}
          <button type="submit" className="btn pri" disabled={busy}>{busy ? "Working…" : way.ok}</button>
          <p className="mut">{way.help}</p>
        </form>
      </main>
    </div>
  );
}

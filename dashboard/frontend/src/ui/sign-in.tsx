"use client";

import { LockKeyhole } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { FieldError, FieldGroup } from "@/components/ui/field";
import { Spinner } from "@/components/ui/spinner";
import { post, type SignedIn } from "@/state/api";
import { useVault } from "@/state/vault";
import { type Blank, BlankLine, Notice } from "./bits";
import { answersOf, type Answers } from "./question";

const username: Blank = { id: "username", label: "Username" };
const twice = (label: string, again: string): Blank[] => [
  { id: "password", label, type: "password" },
  { id: "confirm", label: again, type: "password" },
];

type Way = { title: string; text: string; fields: Blank[]; ok: string; send: (typed: Answers) => Promise<SignedIn> };

const WAYS = {
  login: {
    title: "Sign in", text: "Enter your username and password.", ok: "Sign in",
    fields: [username, { id: "password", label: "Password", type: "password" }],
    send: (typed) => post("/auth/login", typed),
  },
  recover: {
    title: "Set a new password", text: "Use one of your recovery codes. Your saved items stay as they are.", ok: "Set password and sign in",
    fields: [username, { id: "recovery_code", label: "Recovery code" }, ...twice("New password", "Type the new password again")],
    send: ({ password, ...typed }) => post("/auth/recover", { ...typed, new_password: password }),
  },
  restore: {
    title: "Restore from a backup", text: "Your new password applies everywhere, so your other computers are signed out. You also get new recovery codes.", ok: "Restore and sign in",
    fields: [
      { id: "kit", label: "Kit file (optional)", type: "file", optional: true },
      { id: "username", label: "Username (not needed with a kit file)", optional: true },
      { id: "passphrase", label: "Backup passphrase", type: "password" },
      ...twice("New password", "Type the new password again"),
    ],
    send: ({ password, ...typed }) =>
      post("/auth/restore", { ...typed, new_password: password, generate_codes: true, replace_session: true }),
  },
  signup: {
    title: "Create an account", text: "Use a password of at least 8 characters, with a capital letter and a digit.", ok: "Create account",
    fields: [username, { id: "email", label: "Email", type: "email" }, ...twice("Password", "Type the password again")],
    send: (typed) => post("/auth/signup", typed),
  },
} satisfies Record<string, Way>;

const QUIET = "h-auto p-0 font-normal text-muted-foreground underline underline-offset-4 hover:text-foreground";

export function SignIn({ why }: { why: string }) {
  const { ask, load } = useVault();
  const [chosen, setChosen] = useState<keyof typeof WAYS>("login");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const way: Way = WAYS[chosen];
  const login = chosen === "login";
  const go = (to: keyof typeof WAYS) => { setChosen(to); setError(""); };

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
    <main className="flex min-h-svh flex-col items-center justify-center gap-6 px-4 py-10">
      <div className="flex items-center gap-2.5 text-base font-semibold">
        <span className="grid size-8 place-items-center rounded-full bg-primary text-primary-foreground"><LockKeyhole className="size-4" /></span>psamvault
      </div>
      <Card className="w-full max-w-sm">
        <form key={chosen} onSubmit={submit} className="contents">
          <CardHeader>
            <CardTitle><h1 className="text-lg">{way.title}</h1></CardTitle>
            <CardDescription>{way.text}</CardDescription>
          </CardHeader>
          <CardContent>
            <FieldGroup className="gap-5">
              {login && why && !error && <Notice>{why}</Notice>}
              {way.fields.map((field, index) => (
                <BlankLine
                  key={field.id} {...field} autoFocus={index === 0}
                  side={login && field.id === "password" && <Button variant="link" className={QUIET} disabled={busy} onClick={() => go("recover")}>Forgot your password?</Button>}
                />
              ))}
              <FieldError>{error}</FieldError>
            </FieldGroup>
          </CardContent>
          <CardFooter className="flex-col gap-2">
            <Button type="submit" className="w-full" disabled={busy}>{busy && <Spinner />}{busy ? "Working…" : way.ok}</Button>
            {login && <Button variant="outline" className="w-full" disabled={busy} onClick={() => go("restore")}>Restore from a backup</Button>}
            <p className="mt-3 text-center text-muted-foreground">
              {login
                ? <>New to psamvault? <Button variant="link" className={QUIET} disabled={busy} onClick={() => go("signup")}>Create an account</Button></>
                : <Button variant="link" className={QUIET} disabled={busy} onClick={() => go("login")}>Back to sign in</Button>}
            </p>
          </CardFooter>
        </form>
      </Card>
      <p className="max-w-sm text-center text-xs text-muted-foreground">Your password is typed on this computer and stays on it. The psamvault server never receives it.</p>
    </main>
  );
}

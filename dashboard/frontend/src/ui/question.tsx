"use client";

import { useState, type FormEvent } from "react";
import { Dialog, DialogBody, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "./dialog";

export type Field = {
  id: string;
  label: string;
  type?: "text" | "password" | "file" | "email";
  optional?: boolean;
};
export type Answers = Record<string, string>;
export type Ask = {
  title: string;
  text: string;
  fields?: Field[];
  /** Shown once and never again, so only the button closes it. */
  codes?: string[];
  ok: string;
  tone?: "pri" | "bad";
  busy?: string;
  /** Throw an Error to keep the question open with its message. */
  run?: (answers: Answers) => Promise<unknown>;
};

/** What was typed, by field. A file is read here and never uploaded anywhere else. */
export async function answersOf(form: HTMLFormElement): Promise<Answers> {
  const answers: Answers = {};
  for (const [id, value] of new FormData(form)) {
    if (typeof value === "string") {
      answers[id] = value;
      continue;
    }
    if (value.size > 10_000_000) throw new Error("That file is too large.");
    answers[id] = value.size ? await value.text() : "";
  }
  return answers;
}

export function Question({ ask, close }: { ask: Ask; close: () => void }) {
  const [open, setOpen] = useState(true);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const locked = busy || Boolean(ask.codes);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setError("");
    setBusy(true);
    try {
      await ask.run?.(await answersOf(event.currentTarget));
      setOpen(false);
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "That did not work.");
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => { if (!locked) setOpen(next); }}
      onOpenChangeComplete={(now) => { if (!now) close(); }}
      disablePointerDismissal={Boolean(ask.fields)}
    >
      <DialogContent showCloseButton={!locked}>
        <form onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>{ask.title}</DialogTitle>
            <DialogDescription style={{ whiteSpace: "pre-line" }}>{ask.text}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            {ask.codes && <div className="codes mono">{ask.codes.map((code) => <span key={code}>{code}</span>)}</div>}
            {ask.fields?.map((field) => (
              <label key={field.id} className="lab">
                {field.label}
                <input
                  className="in"
                  name={field.id}
                  type={field.type ?? "text"}
                  accept={field.type === "file" ? ".json,application/json" : undefined}
                  autoComplete="off"
                  required={!field.optional}
                />
              </label>
            ))}
            {error && <p className="er" role="alert">{error}</p>}
            {busy && ask.busy && <p className="mut" role="status">{ask.busy}</p>}
          </DialogBody>
          <DialogFooter>
            {ask.codes && (
              <button type="button" className="btn" onClick={() => navigator.clipboard.writeText(ask.codes!.join("\n"))}>Copy all</button>
            )}
            {ask.run && !ask.codes && <DialogClose disabled={busy}>Cancel</DialogClose>}
            <button type="submit" className={`btn ${ask.tone ?? "pri"}`} disabled={busy}>{ask.ok}</button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

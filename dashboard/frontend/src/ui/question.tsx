"use client";

import { useState, type FormEvent } from "react";
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { FieldError, FieldGroup } from "@/components/ui/field";
import { Spinner } from "@/components/ui/spinner";
import { type Blank, BlankLine } from "./bits";

export type Answers = Record<string, string>;
export type Ask = {
  title: string;
  text: string;
  fields?: Blank[];
  /** Shown once and never again, so only the button closes it. */
  codes?: string[];
  ok: string;
  tone?: "bad";
  busy?: string;
  /** Throw an Error to keep the question open with its message. */
  run?: (answers: Answers) => Promise<unknown>;
};

/** Keeps the title and the buttons in view when the middle is taller than the window. */
export const DIALOG = "flex max-h-[calc(100dvh-2rem)] flex-col";
export const MIDDLE = "-mx-6 -my-1 min-h-0 overflow-y-auto px-6 py-1";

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

  async function go(answers: () => Promise<Answers>) {
    if (busy) return;
    setError("");
    setBusy(true);
    try {
      await ask.run?.(await answers());
      setOpen(false);
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "That did not work.");
      setBusy(false);
    }
  }
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    go(() => answersOf(form));
  };
  const state = {
    open,
    onOpenChange: (next: boolean) => { if (!locked) setOpen(next); },
    onOpenChangeComplete: (now: boolean) => { if (!now) close(); },
  };

  // A plain yes or no. Everything else has something to fill in or to read.
  if (ask.run && !ask.fields && !ask.codes) {
    return (
      <AlertDialog {...state}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="wrap-anywhere">{ask.title}</AlertDialogTitle>
            <AlertDialogDescription>{ask.text}</AlertDialogDescription>
          </AlertDialogHeader>
          <FieldError>{error}</FieldError>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
            <AlertDialogAction variant={ask.tone === "bad" ? "destructive" : "default"} disabled={busy} onClick={() => go(async () => ({}))}>
              {busy && <Spinner />}{ask.ok}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    );
  }

  return (
    <Dialog {...state} disablePointerDismissal={Boolean(ask.fields)}>
      <DialogContent showCloseButton={!locked} className={DIALOG}>
        <form onSubmit={submit} className="contents">
          <DialogHeader>
            <DialogTitle className="pr-8 leading-snug wrap-anywhere">{ask.title}</DialogTitle>
            <DialogDescription className={`whitespace-pre-line ${ask.fields || ask.codes ? "" : "max-h-[60dvh] overflow-y-auto"}`}>{ask.text}</DialogDescription>
          </DialogHeader>
          {(ask.fields || ask.codes) && (
            <div className={MIDDLE}>
              <FieldGroup className="gap-5">
                {ask.codes && <div data-codes className="grid gap-1.5 rounded-2xl bg-muted p-4 font-mono">{ask.codes.map((code) => <span key={code}>{code}</span>)}</div>}
                {ask.fields?.map((field) => <BlankLine key={field.id} {...field} />)}
                {busy && ask.busy && <p className="flex items-center gap-2 text-muted-foreground" role="status"><Spinner />{ask.busy}</p>}
              </FieldGroup>
            </div>
          )}
          <FieldError>{error}</FieldError>
          <DialogFooter>
            {ask.codes && <Button variant="outline" onClick={() => navigator.clipboard.writeText(ask.codes!.join("\n"))}>{ask.codes.length > 1 ? "Copy all" : "Copy"}</Button>}
            {ask.run && !ask.codes && <DialogClose disabled={busy} render={<Button variant="outline" />}>Cancel</DialogClose>}
            <Button type="submit" disabled={busy}>{ask.ok}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";

export type Field = {
  id: string;
  label: string;
  type?: "text" | "password" | "file" | "email";
  optional?: boolean;
  start?: string;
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
  const dialog = useRef<HTMLDialogElement>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const locked = busy || Boolean(ask.codes);

  useEffect(() => {
    const before = document.activeElement;
    dialog.current?.showModal();
    return () => {
      if (before instanceof HTMLElement && before.isConnected) before.focus();
    };
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setError("");
    setBusy(true);
    try {
      await ask.run?.(await answersOf(event.currentTarget));
      close();
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "That did not work.");
      setBusy(false);
    }
  }

  return (
    <dialog
      ref={dialog}
      aria-labelledby="question"
      onCancel={(event) => {
        event.preventDefault();
        if (!locked) close();
      }}
      onKeyDown={(event) => {
        // A second Escape would close it even though onCancel says no.
        if (event.key === "Escape" && locked) event.preventDefault();
      }}
    >
      <form onSubmit={submit}>
        <h2 id="question">{ask.title}</h2>
        <p style={{ whiteSpace: "pre-line" }}>{ask.text}</p>
        {ask.codes && <div className="codes mono">{ask.codes.map((code) => <span key={code}>{code}</span>)}</div>}
        {ask.fields?.map((field, index) => (
          <label key={field.id} className="lab">
            {field.label}
            <input
              className="in"
              name={field.id}
              type={field.type ?? "text"}
              defaultValue={field.type === "file" ? undefined : field.start}
              accept={field.type === "file" ? ".json,application/json" : undefined}
              autoComplete="off"
              autoFocus={index === 0}
              required={!field.optional}
            />
          </label>
        ))}
        {error && <p className="er" role="alert">{error}</p>}
        {busy && ask.busy && <p className="mut" role="status">{ask.busy}</p>}
        <div className="wrap end">
          {ask.codes && (
            <button type="button" className="btn" onClick={() => navigator.clipboard.writeText(ask.codes!.join("\n"))}>Copy all</button>
          )}
          {ask.run && !ask.codes && <button type="button" className="btn" disabled={busy} onClick={close}>Cancel</button>}
          <button type="submit" className={`btn ${ask.tone ?? "pri"}`} disabled={busy}>{ask.ok}</button>
        </div>
      </form>
    </dialog>
  );
}

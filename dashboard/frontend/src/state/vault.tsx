"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { type Agent, type Key, type Note, type Policy, type Site, ApiError, begin, get, listen, openWithCode, post } from "./api";
import { FIRST, type Look, readLook, saveLook, wear } from "./look";
import { Question, type Ask } from "@/ui/question";

export type Status = "opening" | "open" | "signed-out" | "closed" | "broken";
type Toast = { text: string; undo?: () => void };

type Vault = {
  status: Status;
  why: string;
  username: string;
  sites: Site[];
  keys: Key[];
  notes: Note[] | null;
  problems: string[];
  policy: Policy | null;
  agents: Agent[] | null;
  look: Look;
  setLook: (look: Look) => void;
  load: (refresh?: boolean) => Promise<void>;
  loadAgents: () => Promise<void>;
  setSites: (change: (rows: Site[]) => Site[]) => void;
  setKeys: (change: (rows: Key[]) => Key[]) => void;
  setNotes: (change: (rows: Note[]) => Note[]) => void;
  loadPolicy: () => Promise<void>;
  /** One change to what agents may do. Asks for the login password when the server wants it. */
  permit: (change: string, entry: string, value: unknown, words: { ask: string; done: string }) => Promise<void>;
  ask: (question: Ask) => void;
  say: (text: string, undo?: () => void) => void;
  /** Say what went wrong, if anything did. */
  attempt: (task: () => Promise<unknown>) => Promise<void>;
  signedOut: () => void;
};

const Context = createContext<Vault | null>(null);

export function useVault(): Vault {
  const vault = useContext(Context);
  if (!vault) throw new Error("outside VaultProvider");
  return vault;
}

const message = (error: unknown) => (error instanceof Error ? error.message : "That did not work.");

export function VaultProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status>("opening");
  const [why, setWhy] = useState("");
  const [username, setUsername] = useState("");
  const [sites, setSites] = useState<Site[]>([]);
  const [keys, setKeys] = useState<Key[]>([]);
  const [notes, setNotes] = useState<Note[] | null>(null);
  const [problems, setProblems] = useState<string[]>([]);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [agents, setAgents] = useState<Agent[] | null>(null);
  const [look, keepLook] = useState<Look>(FIRST);
  const [question, setQuestion] = useState<Ask | null>(null);
  const [toast, setToast] = useState<Toast | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);

  const say = useCallback((text: string, undo?: () => void) => {
    clearTimeout(timer.current);
    setToast({ text, undo });
    timer.current = setTimeout(() => setToast(null), undo ? 12_000 : 5_000);
  }, []);

  const attempt = useCallback(async (task: () => Promise<unknown>) => {
    try {
      await task();
    } catch (error) {
      say(message(error));
    }
  }, [say]);

  const signedOut = useCallback(() => {
    // Nothing of the vault stays in the page.
    setSites([]);
    setKeys([]);
    setNotes(null);
    setPolicy(null);
    setAgents(null);
    setQuestion(null);
    setStatus("signed-out");
  }, []);

  const loadPolicy = useCallback(async () => setPolicy(await get<Policy>("/policy")), []);
  const loadAgents = useCallback(async () => setAgents((await get<{ agents: Agent[] }>("/agents")).agents), []);

  const load = useCallback(async (refresh = false) => {
    try {
      const start = await begin(refresh);
      setUsername(start.username);
      setSites(start.entries ?? []);
      setKeys(start.api_keys ?? []);
      const trouble = [start.entries_error, start.api_keys_error].filter((text): text is string => Boolean(text));
      setProblems([...new Set(trouble)]);
      setStatus("open");
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return; // the listener has set the screen
      setWhy(message(error));
      setStatus("broken");
      return;
    }
    await Promise.allSettled([
      loadPolicy(),
      loadAgents(),
      get<{ notes: Note[] }>("/notes").then(
        (answer) => setNotes(answer.notes),
        (error) => setProblems((known) => [...new Set([...known, message(error)])]),
      ),
    ]);
  }, [loadAgents, loadPolicy]);

  useEffect(() => {
    listen(
      (text) => {
        setWhy(text);
        signedOut();
      },
      () => setStatus("closed"),
    );
    openWithCode().then(() => {
      readLook().then((stored) => {
        keepLook(stored);
        wear(stored);
      }, () => {});
      load();
    });
  }, [load, signedOut]);

  useEffect(() => {
    if (look.mode !== "system") return;
    const system = matchMedia("(prefers-color-scheme: dark)");
    const follow = () => wear(look);
    system.addEventListener("change", follow);
    return () => system.removeEventListener("change", follow);
  }, [look]);

  const setLook = useCallback((next: Look) => {
    keepLook(next);
    wear(next);
    attempt(() => saveLook(next));
  }, [attempt]);

  const permit = useCallback<Vault["permit"]>(async (change, entry, value, words) => {
    const send = async () => {
      const answer = await post<{ state: Policy; undo: string | null }>("/policy", { change, entry, value });
      setPolicy(answer.state);
      const undo = answer.undo;
      say(words.done, undo === null ? undefined : () => attempt(async () => {
        setPolicy((await post<{ state: Policy }>("/policy/undo", { token: undo })).state);
        say("Undone");
      }));
    };
    try {
      await send();
    } catch (error) {
      if (!(error instanceof ApiError && error.needsPassword)) throw error;
      setQuestion({
        title: words.ask,
        text: "This gives agents more access, so enter your login password. You won't be asked again for 5 minutes.",
        fields: [{ id: "password", label: "Login password", type: "password" }],
        ok: "Allow",
        run: async ({ password }) => {
          await post("/confirm", { password });
          await send();
        },
      });
    }
  }, [attempt, say]);

  const value = useMemo<Vault>(() => ({
    status, why, username, sites, keys, notes, problems, policy, agents, look, setLook, load, loadAgents, loadPolicy,
    setSites, setKeys, setNotes: (change) => setNotes((rows) => change(rows ?? [])),
    permit, ask: setQuestion, say, attempt, signedOut,
  }), [status, why, username, sites, keys, notes, problems, policy, agents, look, setLook, load, loadAgents, loadPolicy, permit, say, attempt, signedOut]);

  return (
    <Context value={value}>
      {children}
      {question && <Question key={question.title} ask={question} close={() => setQuestion((now) => (now === question ? null : now))} />}
      <div aria-live="polite">
        {toast && (
          <div className="toast">
            <span>{toast.text}</span>
            {toast.undo && (
              <button type="button" onClick={() => { const undo = toast.undo; setToast(null); undo?.(); }}>Undo</button>
            )}
          </div>
        )}
      </div>
    </Context>
  );
}

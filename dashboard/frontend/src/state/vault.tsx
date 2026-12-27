"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { type Account, type Agent, type Key, type Note, type Policy, type Site, ApiError, begin, get, listen, openWithCode, post } from "./api";
import { FIRST, type Look, readLook, saveLook, shade, wear } from "./look";
import { toast } from "sonner";
import { Toaster } from "@/components/ui/sonner";
import { useIsMobile } from "@/hooks/use-mobile";
import { Question, type Ask } from "@/ui/question";

export type Status = "opening" | "open" | "signed-out" | "closed" | "broken";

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
  account: Account | null;
  look: Look;
  setLook: (look: Look) => void;
  load: (refresh?: boolean) => Promise<void>;
  loadAgents: () => Promise<void>;
  loadAccount: () => Promise<void>;
  setSites: (change: (rows: Site[]) => Site[]) => void;
  setKeys: (change: (rows: Key[]) => Key[]) => void;
  setNotes: (change: (rows: Note[]) => Note[]) => void;
  loadPolicy: () => Promise<void>;
  /** One change to what agents may do. Asks for the login password when the server wants it. */
  permit: (change: string, entry: string, value: unknown, words: { ask: string; done: string | ((now: Policy) => string) }) => Promise<void>;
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
  const [account, setAccount] = useState<Account | null>(null);
  const [look, keepLook] = useState<Look>(FIRST);
  const [question, setQuestion] = useState<Ask | null>(null);
  const phone = useIsMobile();

  const say = useCallback((text: string, undo?: () => void) => {
    toast.dismiss(); // one at a time, so an Undo always belongs to the last change
    toast(text, undo ? { duration: 12_000, action: { label: "Undo", onClick: undo } } : { duration: 5_000 });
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
    setAccount(null);
    setQuestion(null);
    setStatus("signed-out");
  }, []);

  const loadPolicy = useCallback(async () => setPolicy(await get<Policy>("/policy")), []);
  const loadAgents = useCallback(async () => setAgents((await get<{ agents: Agent[] }>("/agents")).agents), []);
  const loadAccount = useCallback(async () => setAccount(await get<Account>("/account")), []);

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
      loadAccount().catch(() => {}),
      get<{ notes: Note[] }>("/notes").then(
        (answer) => setNotes(answer.notes),
        (error) => setProblems((known) => [...new Set([...known, message(error)])]),
      ),
    ]);
  }, [loadAccount, loadAgents, loadPolicy]);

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
      say(typeof words.done === "string" ? words.done : words.done(answer.state), undo === null ? undefined : () => attempt(async () => {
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
    status, why, username, sites, keys, notes, problems, policy, agents, account, look, setLook, load, loadAgents, loadAccount, loadPolicy,
    setSites, setKeys, setNotes: (change) => setNotes((rows) => change(rows ?? [])),
    permit, ask: setQuestion, say, attempt, signedOut,
  }), [status, why, username, sites, keys, notes, problems, policy, agents, account, look, setLook, load, loadAgents, loadAccount, loadPolicy, permit, say, attempt, signedOut]);

  return (
    <Context value={value}>
      {children}
      {question && <Question key={question.title} ask={question} close={() => setQuestion((now) => (now === question ? null : now))} />}
      {/* Where it does not cover the buttons of a dialog. */}
      <Toaster theme={shade(look)} position={phone ? "top-center" : "bottom-right"} />
    </Context>
  );
}

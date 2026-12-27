"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { Icon } from "@/ui/icon";
import { MODES, TOOLS, open } from "@/ui/words";
import type { Mode, Policy, Rule } from "@/state/api";
import { useVault } from "@/state/vault";

const LOOSE: Record<Mode, number> = { enforce: 0, standard: 1, audit: 2, off: 3 };
const modeName = (mode: Mode) => MODES.find((one) => one.id === mode)!.label;
const title = (rule: Rule) => rule.label ?? rule.name;

export default function Page() {
  const { policy, loadPolicy, attempt } = useVault();
  useEffect(() => { attempt(loadPolicy); }, [attempt, loadPolicy]); // a terminal may have changed it
  return (
    <>
      <header className="intro">
        <h1>Agent permissions</h1>
        <p className="mut">These rules cover every agent on this computer. Giving more access asks for your login password. Taking access away doesn’t.</p>
      </header>
      {policy ? <Suspense><Permissions policy={policy} /></Suspense> : <p className="mut" role="status">Reading the rules…</p>}
    </>
  );
}

function Permissions({ policy }: { policy: Policy }) {
  const { permit, attempt } = useVault();
  const wanted = useSearchParams().get("for");
  const [chosen, setChosen] = useState(wanted);
  const [query, setQuery] = useState("");
  const locked = policy.read_only;
  const rules = [...policy.items, ...policy.others].sort((a, b) => title(a).localeCompare(title(b)));
  const text = query.trim().toLowerCase();
  const shown = rules.filter((rule) => rule.name.toLowerCase().includes(text));
  const picked = rules.find((rule) => rule.name === chosen);

  const setMode = (mode: Mode) => {
    if (mode === policy.mode) return;
    const name = modeName(mode);
    attempt(() => permit("mcp-use", "", mode, { ask: `Change the rule to “${name}”?`, done: `The rule is now “${name}”` }));
  };

  return (
    <>
      {locked && <p className="note w">An agent opened this dashboard, so nothing can be changed here. Run pv dashboard yourself in a terminal to change permissions.</p>}
      {policy.warnings.map((warning) => <p className="note w" key={warning}>{warning}</p>)}
      <section className="stack">
        <h2>Everywhere</h2>
        <div className="seg">
          {MODES.map(({ id, label, text: help }) => (
            <button type="button" className="opt" key={id} aria-pressed={policy.mode === id} disabled={locked} onClick={() => setMode(id)}>
              <strong>{label}</strong><span className="mut small">{help}</span>
            </button>
          ))}
        </div>
      </section>
      <section className="stack">
        <div className="head">
          <h2>Per password and key</h2>
          {rules.length > 8 && <input className="in" id="search" type="search" aria-label="Search passwords and keys" placeholder="Search passwords and keys" value={query} onChange={(event) => setQuery(event.target.value)} />}
        </div>
        <div className="wrap legend">
          <Sample look="you" text="You allowed it" /><Sample look="rule" text="Allowed by a rule" /><Sample look="blocked" text="Blocked" />
        </div>
        <div className="split">
          <div className="scroll">
            <table className="t perm">
              <thead><tr><th scope="col">Password or key</th>{TOOLS.map((tool) => <th scope="col" key={tool.id}>{tool.label}</th>)}</tr></thead>
              <tbody>
                {shown.map((rule) => <Row key={`${rule.kind} ${rule.name}`} {...{ rule, locked }} chosen={rule === picked} choose={() => setChosen(rule.name)} />)}
              </tbody>
            </table>
            {!shown.length && <p className="mut none">{text ? "Nothing here matches that." : "Save a password or key first. Its rules appear here."}</p>}
          </div>
          {picked && <Details key={picked.name} rule={picked} policy={policy} close={() => setChosen(null)} />}
        </div>
      </section>
      <Files policy={policy} />
    </>
  );
}

const Box = ({ look }: { look: string }) => <span className={`slot ${look}`}><i><Icon name="tick" /></i></span>;
const Sample = ({ look, text }: { look: string; text: string }) => <span className="key"><Box look={look} />{text}</span>;

function about(rule: Rule): string {
  const parts = [];
  if (rule.kind === "rule") parts.push("Not in your vault");
  if (rule.project) parts.push(rule.project.startsWith("(unscoped)") ? "No project name" : `${rule.project} project`);
  if (rule.mode) parts.push(modeName(rule.mode));
  else if (rule.asks) parts.push("Asks you each time");
  return parts.join(", ");
}

function Row({ rule, locked, chosen, choose }: { rule: Rule; locked: boolean; chosen: boolean; choose: () => void }) {
  const { permit, attempt, say } = useVault();
  const flip = (tool: (typeof TOOLS)[number]) => {
    const now = rule.tools[tool.id];
    const act = tool.can(title(rule));
    if (now === "shared") return say(`This is allowed by a rule for the name “${title(rule)}”, which covers it in every project. Change it in that row.`);
    if (now === "rule") return say("The rule above allows this. To block it, open this one and choose “Only what I allow”.");
    if (now === "blocked") return attempt(() => permit("allow-tool", rule.name, tool.id, { ask: `Let agents ${act}?`, done: `Agents may now ${act}` }));
    const without = rule.effective_mode === "audit" || (rule.effective_mode === "standard" && ["use_credential", "browser_login", "verify_api_key"].includes(tool.id));
    return attempt(() => permit("remove-tool", rule.name, tool.id, {
      ask: "", done: without ? "Your permission is removed, but the rule above still allows this" : `Agents can no longer ${act}`,
    }));
  };
  return (
    <tr className={chosen ? "sel" : undefined}>
      <th scope="row"><button type="button" className="row" onClick={choose}>{title(rule)}<span className="sub">{about(rule)}</span></button></th>
      {TOOLS.map((tool) => {
        const cell = rule.tools[tool.id];
        const label = `${title(rule)}: ${tool.label}, ${open(cell) ? "allowed" : "blocked"}`;
        return (
          <td key={tool.id}>
            <button type="button" className={`slot ${cell}`} aria-pressed={open(cell)} aria-label={label} title={label} disabled={locked} onClick={() => flip(tool)}><i><Icon name="tick" /></i></button>
          </td>
        );
      })}
    </tr>
  );
}

function Details({ rule, policy, close }: { rule: Rule; policy: Policy; close: () => void }) {
  const { permit, attempt, ask } = useVault();
  const name = title(rule);
  const locked = policy.read_only;
  const asks = rule.effective_mode === "enforce" || rule.effective_mode === "standard";

  const setMode = (value: Mode | "") => {
    const looser = LOOSE[value || policy.mode] > LOOSE[rule.effective_mode];
    attempt(() => permit("mode", rule.name, value, {
      ask: looser ? `Loosen the rule for ${name}?` : `Change the rule for ${name}?`, done: `Changed the rule for ${name}`,
    }));
  };
  const addSite = () => ask({
    title: `Send ${name} to another site?`,
    text: "Agents will be able to send it to this address. Use *.example.com to include every address under a site.",
    fields: [{ id: "host", label: "Site address" }],
    ok: "Continue",
    run: ({ host }) => permit("allow-host", rule.name, host.trim(), { ask: `Allow ${host.trim()}?`, done: `${name} may now be sent to ${host.trim()}` }),
  });

  return (
    <aside className="side" aria-label={name}>
      <div className="top">
        <h2>{name}{rule.project && <span className="sub">{about({ ...rule, mode: "", asks: false })}</span>}</h2>
        <button type="button" className="ib" onClick={close} aria-label="Close details" title="Close"><Icon name="close" /></button>
      </div>
      <label className="lab">
        Rule for this one
        <select className="in" value={rule.mode} disabled={locked} onChange={(event) => setMode(event.target.value as Mode | "")}>
          <option value="">Same as everywhere</option>
          {MODES.filter((mode) => mode.id !== "standard").map((mode) => <option key={mode.id} value={mode.id}>{mode.label}</option>)}
        </select>
      </label>
      <label className="tick">
        <input
          type="checkbox" checked={rule.asks} disabled={locked || (rule.asks && !rule.ask)}
          onChange={() => attempt(() => permit("ask-each-time", rule.name, !rule.ask, {
            ask: `Stop asking about ${name}?`, done: rule.ask ? `Agents no longer ask before using ${name}` : `Agents will ask before using ${name}`,
          }))}
        />
        <span>Ask me in the chat each time
          <span className="sub">
            {rule.asks && !rule.ask ? `Set by the rule for the name “${name}”, which covers every project.`
              : asks ? "The agent waits for your yes before it uses this."
              : `Has no effect while the rule is “${modeName(rule.effective_mode)}”.`}
          </span>
        </span>
      </label>
      <div className="stack">
        <strong>Sites it may be sent to</strong>
        <div className="pair"><span>{rule.kind === "site" ? <span className="mono">{rule.name}</span> : "The service’s own addresses"}</span><span className="mut small">Always</span></div>
        {rule.hosts.map((host) => (
          <div className="pair mid" key={host}>
            <span className="mono">{host}</span>
            <button type="button" className="btn sm" disabled={locked} aria-label={`Remove ${host}`} onClick={() => attempt(() => permit("remove-host", rule.name, host, { ask: "", done: `${name} can no longer be sent to ${host}` }))}>Remove</button>
          </div>
        ))}
        <button type="button" className="btn sm" disabled={locked} onClick={addSite}>Add a site</button>
      </div>
    </aside>
  );
}

function Files({ policy }: { policy: Policy }) {
  const { permit, attempt, ask } = useVault();
  const locked = policy.read_only;
  const addFile = () => ask({
    title: "Let agents write keys into a file?",
    text: "The key is stored in that file as plain text. Enter its full path.",
    fields: [{ id: "path", label: "File" }],
    ok: "Continue",
    run: ({ path }) => permit("allow-path", "", path.trim(), { ask: "Allow this file?", done: `Agents may write to ${path.trim()}` }),
  });
  return (
    <section>
      <h2 className="over">Commands and files</h2>
      <div className="line">
        <div>
          <strong>Combined shell commands</strong>
          <p className="mut">Lets an agent chain commands with pipes and &amp;&amp; while it holds a secret. {policy.shell ? "Allowed now." : "Blocked now."}</p>
        </div>
        <button type="button" className="btn" disabled={locked} onClick={() => attempt(() => permit("allow-shell", "", !policy.shell, { ask: "Allow combined shell commands?", done: policy.shell ? "Combined commands are blocked" : "Combined commands are allowed" }))}>{policy.shell ? "Turn off" : "Allow"}</button>
      </div>
      {policy.paths.map((path) => (
        <div className="line" key={path}>
          <div><span className="mono">{path}</span><p className="mut">Agents may write a key here.</p></div>
          <button type="button" className="btn" disabled={locked} aria-label={`Remove ${path}`} onClick={() => attempt(() => permit("remove-path", "", path, { ask: "", done: `Agents can no longer write to ${path}` }))}>Remove</button>
        </div>
      ))}
      <div className="line">
        <p className="mut">Agents can only write keys into places listed here, or into their own settings.</p>
        <button type="button" className="btn" disabled={locked} onClick={addFile}>Add a file</button>
      </div>
    </section>
  );
}

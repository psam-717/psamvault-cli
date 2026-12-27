"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Icon, type IconName } from "@/ui/icon";
import { ago, when } from "@/ui/words";
import type { Agent } from "@/state/api";
import { useVault } from "@/state/vault";

const STATUS: Record<Agent["status"], { label: string; tone: string; icon: IconName; box: string }> = {
  healthy: { label: "Healthy", tone: "ok", icon: "good", box: "" },
  attention: { label: "Needs attention", tone: "wa", icon: "warn", box: "w" },
  silent: { label: "Not responding", tone: "er", icon: "bad", box: "b" },
  off: { label: "Off", tone: "mut", icon: "off", box: "" },
};
const VAULT: Record<string, string> = { ok: "Opens", locked: "Keychain locked", "signed-out": "Signed out", expired: "Login ended" };
const EVERY = 15_000;

const Status = ({ of }: { of: Agent["status"] }) => {
  const { label, tone, icon } = STATUS[of];
  return <span className={`st ${tone}`}><Icon name={icon} />{label}</span>;
};
const lastUse = ({ last }: Agent) => (last ? `${last.what}${last.entry ? `: ${last.entry}` : ""}` : "Nothing yet");

export default function Agents() {
  const { agents, loadAgents, attempt } = useVault();
  const [chosen, setChosen] = useState<string | null>(null);

  useEffect(() => {
    attempt(loadAgents);
    // A failed round is not worth a message. The next one is 15 seconds away.
    const timer = setInterval(() => { if (!document.hidden) loadAgents().catch(() => {}); }, EVERY);
    return () => clearInterval(timer);
  }, [attempt, loadAgents]);

  const agent = agents?.find((one) => one.id === chosen) ?? agents?.[0];
  return (
    <>
      <header className="intro">
        <h1>Connected agents</h1>
        <p className="mut">Each agent runs its own copy of psamvault-mcp. This list updates by itself while the page is open.</p>
      </header>
      {!agents && <p className="mut" role="status">Looking for agents…</p>}
      {agents && !agent && (
        <div className="stack narrow">
          <h2>No agents yet</h2>
          <p className="mut">An agent appears here once it starts a psamvault-mcp newer than 0.8.0. Update psamvault-mcp, then start a new session in your agent.</p>
        </div>
      )}
      {agents && agent && (
        <div className="split">
          <section className="scroll" aria-label="Agents">
            <table className="t">
              <thead><tr><th scope="col">Agent</th><th scope="col">Status</th><th scope="col" className="hide2">Last used</th><th scope="col" className="hide">Version</th></tr></thead>
              <tbody>
                {agents.map((one) => (
                  <tr key={one.id} className={one.id === agent.id ? "sel" : undefined}>
                    <th scope="row"><button type="button" className="row" onClick={() => setChosen(one.id)}>{one.name}</button></th>
                    <td><Status of={one.status} /></td>
                    <td className="mut hide2">{lastUse(one)}{one.last && <span className="sub">{when(one.last.at)}</span>}</td>
                    <td className="mono hide">{one.version}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Meanings />
          </section>
          <Details agent={agent} />
        </div>
      )}
    </>
  );
}

function Details({ agent }: { agent: Agent }) {
  const off = agent.status === "off";
  const rows: [string, string, string?][] = [
    [off ? "Last connected" : "Connected", when(agent.started_at)],
    off
      ? ["Session", agent.ended_at ? "Ended normally" : "Stopped without saying so"]
      : ["Last check-in", ago(agent.seen_at), agent.status === "silent" ? "er" : ""],
  ];
  if (!off) {
    const vault = agent.status === "silent" ? "Unknown" : VAULT[agent.vault ?? ""] ?? "Not used yet";
    rows.push(["Vault", vault, agent.status === "attention" && agent.vault !== "ok" && VAULT[agent.vault ?? ""] ? "wa" : ""]);
    rows.push(["psamvault-mcp", `${agent.version ?? "Unknown"}${agent.outdated ? ", restart needed" : ""}`, agent.outdated ? "wa" : ""]);
  }
  if (agent.client_version) rows.push([`${agent.name} version`, agent.client_version]);
  return (
    <aside className="side" aria-label={agent.name}>
      <div className="stack"><h2>{agent.name}</h2><Status of={agent.status} /></div>
      {agent.fix && <p className={`note ${STATUS[agent.status].box}`}>{agent.fix}</p>}
      <div className="stack">
        {rows.map(([label, text, tone]) => (
          <div className="pair" key={label}><span className="mut">{label}</span><span className={tone}>{text}</span></div>
        ))}
      </div>
      <Link className="btn sm" href="/activity">See what agents did</Link>
    </aside>
  );
}

const Meanings = () => (
  <details className="more">
    <summary>What each status means</summary>
    <div className="stack">
      <p><strong>Healthy.</strong> Running, checked in within the last two minutes, and able to open the vault.</p>
      <p><strong>Needs attention.</strong> Running, but something will stop it working: an old version, a locked keychain or an ended login.</p>
      <p><strong>Not responding.</strong> The process exists but has stopped checking in.</p>
      <p><strong>Off.</strong> The agent closed, or its session ended.</p>
      <p className="mut">An agent tells psamvault its own name, so the name helps you recognise it. It isn’t proof of who it is, and permissions never depend on it.</p>
    </div>
  </details>
);

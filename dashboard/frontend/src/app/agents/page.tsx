"use client";

import { ChevronDown, CircleCheck, CircleX, type LucideIcon, PowerOff, TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";
import { Lead, LinkButton, Notice, Waiting } from "@/ui/bits";
import { ago, when } from "@/ui/words";
import type { Agent } from "@/state/api";
import { useVault } from "@/state/vault";

const STATUS: Record<Agent["status"], { label: string; tone: string; icon: LucideIcon }> = {
  healthy: { label: "Healthy", tone: "text-good", icon: CircleCheck },
  attention: { label: "Needs attention", tone: "text-warn", icon: TriangleAlert },
  silent: { label: "Not responding", tone: "text-destructive", icon: CircleX },
  off: { label: "Off", tone: "text-muted-foreground", icon: PowerOff },
};
const VAULT: Record<string, string> = { ok: "Opens", locked: "Keychain locked", "signed-out": "Signed out", expired: "Login ended" };
const EVERY = 15_000;

function Status({ of }: { of: Agent["status"] }) {
  const { label, tone, icon: Icon } = STATUS[of];
  return <Badge variant="outline" className={tone}><Icon data-icon="inline-start" />{label}</Badge>;
}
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
      <Lead title="Connected agents">Each agent runs its own copy of psamvault-mcp. This list updates by itself while the page is open.</Lead>
      {!agents && <Waiting rows={3}>Looking for agents…</Waiting>}
      {agents && !agent && (
        <Empty className="border">
          <EmptyHeader>
            <EmptyTitle>No agents yet</EmptyTitle>
            <EmptyDescription>An agent appears here once it starts a psamvault-mcp newer than 0.8.0. Update psamvault-mcp, then start a new session in your agent.</EmptyDescription>
          </EmptyHeader>
        </Empty>
      )}
      {agents && agent && (
        <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
          <div className="grid min-w-0 gap-3">
            <section aria-label="Agents" className="overflow-hidden rounded-2xl border bg-card">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead scope="col" className="pl-4">Agent</TableHead><TableHead scope="col">Status</TableHead>
                    <TableHead scope="col" className="hidden md:table-cell">Last used</TableHead><TableHead scope="col" className="hidden lg:table-cell">Version</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {agents.map((one) => (
                    <TableRow key={one.id} data-state={one.id === agent.id ? "selected" : undefined}>
                      <TableHead scope="row" className="pl-4 whitespace-normal">
                        <button type="button" className="w-full rounded-md py-2 text-left outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50" onClick={() => setChosen(one.id)}>{one.name}</button>
                      </TableHead>
                      <TableCell><Status of={one.status} /></TableCell>
                      <TableCell className="hidden whitespace-normal text-muted-foreground md:table-cell">{lastUse(one)}{one.last && <span className="block text-xs">{when(one.last.at)}</span>}</TableCell>
                      <TableCell className="hidden font-mono text-xs lg:table-cell">{one.version}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </section>
            <Meanings />
          </div>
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
      : ["Last check-in", ago(agent.seen_at), agent.status === "silent" ? "text-destructive" : ""],
  ];
  if (!off) {
    const vault = agent.status === "silent" ? "Unknown" : VAULT[agent.vault ?? ""] ?? "Not used yet";
    rows.push(["Vault", vault, agent.status === "attention" && agent.vault !== "ok" && VAULT[agent.vault ?? ""] ? "text-warn" : ""]);
    rows.push(["psamvault-mcp", `${agent.version ?? "Unknown"}${agent.outdated ? ", restart needed" : ""}`, agent.outdated ? "text-warn" : ""]);
  }
  if (agent.client_version) rows.push([`${agent.name} version`, agent.client_version]);
  return (
    <aside aria-label={agent.name}>
      <Card>
        <CardHeader>
          <CardTitle className="wrap-anywhere"><h2>{agent.name}</h2></CardTitle>
          <CardDescription><Status of={agent.status} /></CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4">
          {agent.fix && (off ? <p>{agent.fix}</p> : <Notice tone={agent.status === "silent" ? "bad" : "warn"}>{agent.fix}</Notice>)}
          <dl className="grid gap-2">
            {rows.map(([label, text, tone]) => (
              <div className="flex justify-between gap-4" key={label}><dt className="text-muted-foreground">{label}</dt><dd className={cn("text-right wrap-anywhere", tone)}>{text}</dd></div>
            ))}
          </dl>
        </CardContent>
        <CardFooter><LinkButton href="/activity">See what agents did</LinkButton></CardFooter>
      </Card>
    </aside>
  );
}

const Meanings = () => (
  <Collapsible>
    <CollapsibleTrigger render={<Button variant="ghost" size="sm" className="group" />}>
      What each status means<ChevronDown data-icon="inline-end" className="transition-transform group-aria-expanded:rotate-180" />
    </CollapsibleTrigger>
    <CollapsibleContent className="grid max-w-[66ch] gap-2 px-3 pt-3">
      <p><strong>Healthy.</strong> Running, checked in within the last two minutes, and able to open the vault.</p>
      <p><strong>Needs attention.</strong> Running, but something will stop it working: an old version, a locked keychain or an ended login.</p>
      <p><strong>Not responding.</strong> The process exists but has stopped checking in.</p>
      <p><strong>Off.</strong> The agent closed, or its session ended.</p>
      <p className="text-muted-foreground">An agent tells psamvault its own name, so the name helps you recognise it. It isn’t proof of who it is, and permissions never depend on it.</p>
    </CollapsibleContent>
  </Collapsible>
);

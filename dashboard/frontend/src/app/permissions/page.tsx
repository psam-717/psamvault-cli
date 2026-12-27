"use client";

import { useSearchParams } from "next/navigation";
import { ChevronRight, X } from "lucide-react";
import { Fragment, Suspense, useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Empty, EmptyDescription } from "@/components/ui/empty";
import { Field, FieldContent, FieldDescription, FieldLabel, FieldTitle } from "@/components/ui/field";
import { ItemGroup } from "@/components/ui/item";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";
import { IconButton, Lead, Notice, Row, Search, Waiting } from "@/ui/bits";
import { MODES, TOOLS, open } from "@/ui/words";
import type { Cell, Mode, Policy, Rule } from "@/state/api";
import { useVault } from "@/state/vault";

const LOOSE: Record<Mode, number> = { enforce: 0, standard: 1, audit: 2, off: 3 };
const modeName = (mode: Mode) => MODES.find((one) => one.id === mode)!.label;
const title = (rule: Rule) => rule.label ?? rule.name;
const KIND: Record<Rule["kind"], string> = { site: "Password", key: "API key", rule: "" };

export default function Page() {
  const { policy, loadPolicy, attempt } = useVault();
  useEffect(() => { attempt(loadPolicy); }, [attempt, loadPolicy]); // a terminal may have changed it
  return (
    <>
      <Lead title="Agent permissions">These rules cover every agent on this computer. Giving more access asks for your login password. Taking access away doesn’t.</Lead>
      {policy ? <Suspense><Permissions policy={policy} /></Suspense> : <Waiting>Reading the rules…</Waiting>}
    </>
  );
}

function Permissions({ policy }: { policy: Policy }) {
  const { permit, attempt } = useVault();
  const wanted = useSearchParams().get("for");
  const [chosen, setChosen] = useState(wanted);
  const [lastChosen, setLastChosen] = useState(wanted);
  const [query, setQuery] = useState("");
  const locked = policy.read_only;
  const rules = [...policy.items, ...policy.others].sort((a, b) => title(a).localeCompare(title(b)));
  const text = query.trim().toLowerCase();
  const shown = rules.filter((rule) => rule.name.toLowerCase().includes(text));
  const picked = rules.find((rule) => rule.name === chosen);
  const panelRule = picked ?? rules.find((rule) => rule.name === lastChosen);
  const open = Boolean(picked);
  const choose = (name: string) => {
    if (chosen === name) {
      setChosen(null);
      return;
    }
    setChosen(name);
    setLastChosen(name);
  };

  const setMode = (mode: Mode) => {
    if (mode === policy.mode) return;
    const name = modeName(mode);
    attempt(() => permit("mcp-use", "", mode, { ask: `Change the rule to “${name}”?`, done: `The rule is now “${name}”` }));
  };

  return (
    <>
      {locked && <Notice>An agent opened this dashboard, so nothing can be changed here. Run pv dashboard yourself in a terminal to change permissions.</Notice>}
      {policy.warnings.map((warning) => <Notice key={warning}>{warning}</Notice>)}
      <section className="grid gap-3">
        <h2 id="everywhere">Everywhere</h2>
        <RadioGroup aria-labelledby="everywhere" className="sm:grid-cols-2 2xl:grid-cols-4" value={policy.mode} disabled={locked} onValueChange={(mode) => setMode(mode as Mode)}>
          {MODES.map(({ id, label, text: help }) => (
            <FieldLabel key={id} className="bg-card">
              <Field orientation="horizontal">
                <FieldContent><FieldTitle>{label}</FieldTitle><FieldDescription>{help}</FieldDescription></FieldContent>
                <RadioGroupItem value={id} aria-label={label} />
              </Field>
            </FieldLabel>
          ))}
        </RadioGroup>
      </section>
      <section className="grid grid-cols-[minmax(0,1fr)] gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2>Per password and key</h2>
          {rules.length > 8 && <Search label="Search passwords and keys" value={query} change={setQuery} />}
        </div>
        <p className="text-sm text-muted-foreground">Select a password or key to see and change what agents may do with it.</p>
        <div className="overflow-hidden rounded-2xl border bg-card">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead scope="col" className="pl-4">Password or key</TableHead>
                <TableHead scope="col" className="w-28 text-center">Type</TableHead>
                <TableHead scope="col">Agent access</TableHead>
                <TableHead scope="col" className="w-0 pr-4"><span className="sr-only">Manage</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((rule) => {
                const key = `${rule.kind} ${rule.name}`;
                const showPanel = rule.name === lastChosen && panelRule;
                return (
                  <Fragment key={key}>
                    <RuleRow rule={rule} chosen={rule === picked} choose={() => choose(rule.name)} />
                    {showPanel && <DetailRow rule={panelRule} policy={policy} open={open} close={() => setChosen(null)} />}
                  </Fragment>
                );
              })}
            </TableBody>
          </Table>
          {!shown.length && <Empty><EmptyDescription>{text ? "Nothing here matches that." : "Save a password or key first. Its rules appear here."}</EmptyDescription></Empty>}
        </div>
      </section>
      <Files policy={policy} />
    </>
  );
}

/** A tick that comes from a rule is only outlined, so it differs from one the user set. */
const tint = (cell: Cell) => cn("size-5", (cell === "rule" || cell === "shared") && "border-primary data-checked:bg-secondary data-checked:text-primary dark:data-checked:bg-secondary");

function about(rule: Rule): string {
  const parts = [];
  if (rule.kind === "rule") parts.push("Not in your vault");
  if (rule.project) parts.push(rule.project.startsWith("(unscoped)") ? "No project name" : `${rule.project} project`);
  if (rule.mode) parts.push(modeName(rule.mode));
  else if (rule.asks) parts.push("Asks you each time");
  return parts.join(", ");
}

function RuleRow({ rule, chosen, choose }: { rule: Rule; chosen: boolean; choose: () => void }) {
  const allowed = TOOLS.filter((tool) => open(rule.tools[tool.id]));
  const count = allowed.length;
  const full = count === TOOLS.length;
  const byYou = allowed.some((tool) => rule.tools[tool.id] === "you");
  const byRule = allowed.some((tool) => rule.tools[tool.id] !== "you");
  const asks = rule.asks && (rule.effective_mode === "enforce" || rule.effective_mode === "standard");
  const state = count === 0 ? "Blocked" : full ? "Full access" : `Limited · ${count} of ${TOOLS.length}`;
  const detail = count === 0 ? "No agent can use this." : full ? "All 6 actions allowed" : allowed.map((tool) => tool.label).join(" · ");
  return (
    <TableRow data-state={chosen ? "selected" : undefined} className="cursor-pointer" onClick={choose}>
      <TableHead scope="row" className="h-auto py-2 pl-4 whitespace-normal">
        <button type="button" className="w-full rounded-md py-1 text-left wrap-anywhere outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50" onClick={(event) => { event.stopPropagation(); choose(); }}>
          {title(rule)}<span className="block text-xs font-normal text-muted-foreground">{about(rule)}</span>
        </button>
      </TableHead>
      <TableCell className="w-28 py-2 text-center">
        {KIND[rule.kind] && <Badge variant="outline" className="min-w-20 justify-center px-1.5 font-normal text-muted-foreground">{KIND[rule.kind]}</Badge>}
      </TableCell>
      <TableCell className="py-2 whitespace-normal">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant={full ? "secondary" : "outline"} className={cn(count === 0 && "text-muted-foreground", full && "text-good")}>{state}</Badge>
          {byRule && <Badge variant="outline" className="border-primary/50 text-muted-foreground">{byYou ? "Partly by rule" : "By a rule"}</Badge>}
          {asks && <Badge variant="outline" className="text-muted-foreground">Asks each time</Badge>}
        </div>
        <p className="mt-1 text-xs text-muted-foreground">{detail}</p>
      </TableCell>
      <TableCell className="w-0 py-2 pr-4 text-right text-muted-foreground">
        <ChevronRight aria-hidden="true" className={cn("ml-auto size-4 transition-transform duration-200", chosen && "rotate-90 text-foreground")} />
      </TableCell>
    </TableRow>
  );
}

function DetailRow({ rule, policy, open, close }: { rule: Rule; policy: Policy; open: boolean; close: () => void }) {
  const [grown, setGrown] = useState(false);
  useEffect(() => {
    if (!open) {
      setGrown(false);
      return;
    }
    const frame = requestAnimationFrame(() => setGrown(true));
    return () => cancelAnimationFrame(frame);
  }, [open]);
  return (
    <TableRow className="border-0 hover:bg-transparent">
      <TableCell colSpan={4} className="p-0 whitespace-normal">
        <div
          aria-hidden={!open}
          inert={!open}
          className={cn("grid overflow-hidden transition-[grid-template-rows] duration-300 ease-out", open && grown ? "grid-rows-[1fr]" : "grid-rows-[0fr]")}
        >
          <div className={cn("min-h-0 overflow-hidden border-t bg-muted/20 transition-[opacity,transform] duration-300 ease-out", open && grown ? "translate-y-0 opacity-100" : "-translate-y-2 opacity-0")}>
            <Details rule={rule} policy={policy} close={close} />
          </div>
        </div>
      </TableCell>
    </TableRow>
  );
}

function Details({ rule, policy, close }: { rule: Rule; policy: Policy; close: () => void }) {
  const { permit, attempt, ask, say } = useVault();
  const name = title(rule);
  const locked = policy.read_only;
  const asks = rule.effective_mode === "enforce" || rule.effective_mode === "standard";
  const allowed = TOOLS.filter((tool) => open(rule.tools[tool.id]));
  const own = TOOLS.filter((tool) => rule.tools[tool.id] === "you");
  const blocked = TOOLS.filter((tool) => rule.tools[tool.id] === "blocked");
  const canBlock = allowed.some((tool) => rule.tools[tool.id] !== "shared");

  const flip = (tool: (typeof TOOLS)[number]) => {
    const now = rule.tools[tool.id];
    const act = tool.can(name);
    if (now === "shared") return say(`This is allowed by a rule for the name “${name}”, which covers it in every project. Change it in that row.`);
    if (now === "rule") return say("The rule above allows this. To block it, choose “Only what I allow” for this one.");
    if (now === "blocked") return attempt(() => permit("allow-tool", rule.name, tool.id, { ask: `Let agents ${act}?`, done: `Agents may now ${act}` }));
    const without = rule.effective_mode === "audit" || (rule.effective_mode === "standard" && ["use_credential", "browser_login", "verify_api_key"].includes(tool.id));
    return attempt(() => permit("remove-tool", rule.name, tool.id, {
      ask: "", done: without ? "Your permission is removed, but the rule above still allows this" : `Agents can no longer ${act}`,
    }));
  };

  const allowAll = () => attempt(() => permit("mode", rule.name, "audit", {
    ask: `Let agents use all of ${name}?`, done: `Agents may now use all of ${name}`,
  }));

  const blockAll = () => attempt(async () => {
    for (const tool of own) {
      await permit("remove-tool", rule.name, tool.id, { ask: "", done: `Agents can no longer ${tool.can(name)}` });
    }
    if (rule.effective_mode !== "enforce") {
      await permit("mode", rule.name, "enforce", { ask: `Block agents from using ${name}?`, done: `Agents can no longer use ${name}` });
    } else if (own.length) {
      say(`Agents can no longer use ${name}`);
    }
  });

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
    <aside aria-label={name} className="grid gap-5 p-4 sm:p-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)] lg:gap-8">
      <div className="flex items-start justify-between gap-3 lg:col-span-2">
        <div className="grid gap-1">
          <h2 className="wrap-anywhere text-base font-medium">{name}</h2>
          {rule.project && <p className="text-sm text-muted-foreground">{about({ ...rule, mode: "", asks: false })}</p>}
        </div>
        <IconButton label="Close details" tip="Close" onClick={close}><X /></IconButton>
      </div>
      <div className="grid content-start gap-5">
        <div className="grid gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong className="font-medium">What agents can do</strong>
            <div className="flex items-center gap-1">
              <Button type="button" variant="outline" size="xs" disabled={locked || !blocked.length} onClick={allowAll}>Allow all</Button>
              <Button type="button" variant="outline" size="xs" disabled={locked || !canBlock} onClick={blockAll}>Block all</Button>
            </div>
          </div>
          <div className="grid gap-3">
            {TOOLS.map((tool) => {
              const cell = rule.tools[tool.id];
              const label = `${name}: ${tool.label}, ${open(cell) ? "allowed" : "blocked"}`;
              const why = cell === "you" ? "Allowed by you" : cell === "rule" ? "Allowed by a rule" : cell === "shared" ? "Allowed by a rule for this name" : "Blocked";
              return (
                <Field key={tool.id} orientation="horizontal" className="items-center gap-3">
                  <FieldContent>
                    <FieldLabel htmlFor={`tool-${tool.id}`}>{tool.label}</FieldLabel>
                    <FieldDescription className="text-xs">{why}</FieldDescription>
                  </FieldContent>
                  <Checkbox id={`tool-${tool.id}`} className={tint(cell)} checked={open(cell)} aria-label={label} disabled={locked} onCheckedChange={() => flip(tool)} />
                </Field>
              );
            })}
          </div>
        </div>
      </div>
      <div className="grid content-start gap-5">
        <Field>
          <FieldLabel htmlFor="rule">Rule for this one</FieldLabel>
          <NativeSelect id="rule" className="w-full" value={rule.mode} disabled={locked} onChange={(event) => setMode(event.target.value as Mode | "")}>
            <NativeSelectOption value="">Same as everywhere</NativeSelectOption>
            {MODES.filter((mode) => mode.id !== "standard").map((mode) => <NativeSelectOption key={mode.id} value={mode.id}>{mode.label}</NativeSelectOption>)}
          </NativeSelect>
        </Field>
        <Field orientation="horizontal">
          <FieldContent>
            <FieldLabel htmlFor="asks">Ask me in the chat each time</FieldLabel>
            <FieldDescription>
              {rule.asks && !rule.ask ? `Set by the rule for the name “${name}”, which covers every project.`
                : asks ? "The agent waits for your yes before it uses this."
                : `Has no effect while the rule is “${modeName(rule.effective_mode)}”.`}
            </FieldDescription>
          </FieldContent>
          <Switch
            id="asks" checked={rule.asks} disabled={locked || (rule.asks && !rule.ask)}
            onCheckedChange={() => attempt(() => permit("ask-each-time", rule.name, !rule.ask, {
              ask: `Stop asking about ${name}?`, done: rule.ask ? `Agents no longer ask before using ${name}` : `Agents will ask before using ${name}`,
            }))}
          />
        </Field>
        <div className="grid gap-2">
          <strong className="font-medium">Sites it may be sent to</strong>
          <div className="flex justify-between gap-3">
            {rule.kind === "site" ? <span className="font-mono text-xs/5 wrap-anywhere">{rule.name}</span> : <span>The service’s own addresses</span>}<span className="text-muted-foreground">Always</span>
          </div>
          {rule.hosts.map((host) => (
            <div className="flex items-center justify-between gap-3" key={host}>
              <span className="font-mono text-xs wrap-anywhere">{host}</span>
              <Button variant="ghost" size="sm" disabled={locked} aria-label={`Remove ${host}`} onClick={() => attempt(() => permit("remove-host", rule.name, host, { ask: "", done: `${name} can no longer be sent to ${host}` }))}>Remove</Button>
            </div>
          ))}
          <div><Button variant="outline" size="sm" disabled={locked} onClick={addSite}>Add a site</Button></div>
        </div>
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
    <section className="grid gap-3">
      <h2>Commands and files</h2>
      <ItemGroup className="gap-3">
        <Row title="Combined shell commands" text="Lets an agent chain commands with pipes and && while it holds a secret.">
          <Switch
            aria-label="Combined shell commands" checked={policy.shell} disabled={locked}
            onCheckedChange={() => attempt(() => permit("allow-shell", "", !policy.shell, { ask: "Allow combined shell commands?", done: policy.shell ? "Combined commands are blocked" : "Combined commands are allowed" }))}
          />
        </Row>
        {policy.paths.map((path) => (
          <Row key={path} mono title={path} text="Agents may write a key here.">
            <Button variant="outline" disabled={locked} aria-label={`Remove ${path}`} onClick={() => attempt(() => permit("remove-path", "", path, { ask: "", done: `Agents can no longer write to ${path}` }))}>Remove</Button>
          </Row>
        ))}
        <Row title="Files agents may write keys into" text="Agents can only write keys into places listed here, or into their own settings.">
          <Button variant="outline" disabled={locked} onClick={addFile}>Add a file</Button>
        </Row>
      </ItemGroup>
    </section>
  );
}

"use client";

import { Button } from "@/components/ui/button";
import { Field, FieldLabel, FieldLegend, FieldSet, FieldTitle } from "@/components/ui/field";
import { ItemGroup } from "@/components/ui/item";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Row } from "@/ui/bits";
import { useSignOut } from "@/ui/shell";
import { useAccount } from "@/state/account";
import { type Look, type Set, SETS } from "@/state/look";
import { useVault } from "@/state/vault";

const MODES: [Look["mode"], string][] = [["dark", "Dark"], ["light", "Light"], ["system", "Same as computer"]];
const REVEAL = {
  "human-only": "Only you. An agent is refused unless you let it see one item once.",
  strict: "Only you. An agent, or a program psamvault can’t identify, is refused unless you let it see one item once.",
  open: "You and every agent on this computer. To keep agents out, run pv policy set human-only in a terminal.",
};

/** The change list is wrapped for a terminal: a line that starts with spaces goes on from the one before. */
const inFull = (lines: string[]) => lines.map((line) => (line.startsWith(" ") ? ` ${line.trim()}` : `\n\n${line.replace(/\s+/g, " ")}`)).join("").trim();

export default function Settings() {
  const { look, setLook, username, policy, ask } = useVault();
  const [account] = useAccount();
  const signOut = useSignOut();
  return (
    <>
      <h1>Settings</h1>
      <section className="grid max-w-4xl gap-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="grid gap-1"><h2>Theme</h2><p className="text-muted-foreground">Dark and light each keep their own colours.</p></div>
          <ToggleGroup
            aria-label="Theme" variant="outline" spacing={0} value={[look.mode]}
            onValueChange={([mode]) => { if (mode) setLook({ ...look, mode: mode as Look["mode"] }); }}
          >
            {MODES.map(([mode, label]) => <ToggleGroupItem key={mode} value={mode} className="aria-pressed:bg-primary aria-pressed:text-primary-foreground">{label}</ToggleGroupItem>)}
          </ToggleGroup>
        </div>
        {(["dark", "light"] as const).map((shade) => (
          <FieldSet key={shade} className="gap-3">
            <FieldLegend variant="label">{shade === "dark" ? "Dark colours" : "Light colours"}</FieldLegend>
            <RadioGroup
              aria-label={shade === "dark" ? "Dark colours" : "Light colours"} className="grid-cols-2 lg:grid-cols-4" value={look[shade]}
              onValueChange={(id) => setLook({ ...look, [shade]: id as Set, mode: look.mode === "system" ? "system" : shade })}
            >
              {SETS.map(([id, name]) => (
                <FieldLabel key={id} className="bg-card">
                  <Field>
                    <Sample id={id} shade={shade} />
                    <Field orientation="horizontal" className="gap-2"><RadioGroupItem value={id} /><FieldTitle className="leading-tight">{name}</FieldTitle></Field>
                  </Field>
                </FieldLabel>
              ))}
            </RadioGroup>
          </FieldSet>
        ))}
      </section>
      <ItemGroup className="max-w-4xl gap-3">
        <Row title="Account" text={`Signed in as ${username}${account?.email ? ` (${account.email})` : ""}.`}>
          <Button variant="outline" onClick={signOut}>Sign out</Button>
        </Row>
        {policy && <Row title="Who can see a password in plain text" text={REVEAL[policy.reveal]} />}
        {account && (
          <Row title="Version" text={`psamvault ${account.version}${account.mcp_version ? ` and psamvault-mcp ${account.mcp_version}` : ""}. To update, run pv upgrade in a terminal.`}>
            <Button variant="outline" onClick={() => ask({ title: `New in ${account.version}`, text: inFull(account.news), ok: "Close" })}>What’s new</Button>
          </Row>
        )}
        <Row title="Remove psamvault" text="Run pv uninstall in a terminal. It saves an encrypted copy of your vault first." />
      </ItemGroup>
    </>
  );
}

/** A small page in the colours of one theme. The class sets them, as on the real page. */
const Sample = ({ id, shade }: { id: Set; shade: "dark" | "light" }) => (
  <span aria-hidden="true" className={`p${id} ${shade} flex h-18 overflow-hidden rounded-lg border border-(--line) bg-(--bg)`}>
    <span className="w-7 border-r border-(--line) bg-(--rail)" />
    <span className="grid flex-1 content-start gap-1.5 p-2.5">
      <span className="h-1.5 w-4/5 rounded-full bg-(--mut)" /><span className="h-1.5 w-1/2 rounded-full bg-(--mut)" /><span className="h-4 w-12 rounded-full bg-(--acc)" />
    </span>
  </span>
);

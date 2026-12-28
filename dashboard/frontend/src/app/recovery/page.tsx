"use client";

import { Button } from "@/components/ui/button";
import { ItemGroup } from "@/components/ui/item";
import { type Blank, Notice, Row, Waiting } from "@/ui/bits";
import { shortDate } from "@/ui/words";
import { useAccount } from "@/state/account";
import { type Account, post } from "@/state/api";
import { useVault } from "@/state/vault";

const LOGIN: Blank = { id: "password", label: "Login password", type: "password" };
const passphrase = (label: string, again: string): Blank[] => [
  { id: "passphrase", label, type: "password" },
  { id: "confirm", label: again, type: "password" },
];

function aboutBackups({ backups }: Account): string {
  const good = backups.filter((backup) => !backup.old);
  if (!good.length) return "You have no backup. Without one, a lost computer and a forgotten password mean a lost vault.";
  const [last] = [...good].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? ""));
  const made = last.created_at ? `Made ${shortDate(last.created_at)}` : "Made earlier";
  const checked = last.verified_at ? `and last used ${shortDate(last.verified_at)}` : "and not used yet";
  return `${good.length > 1 ? `${good.length} backups. The newest was ${made.toLowerCase()}` : made} ${checked}. The kit file and its passphrase open your vault on another computer.`;
}

export default function Recovery() {
  const { ask, say, load } = useVault();
  const [account, reload] = useAccount();
  const hasCodes = Boolean(account?.codes);
  const hasBackup = Boolean(account?.backups.some((backup) => !backup.old));

  const changePassword = () => ask({
    title: "Change your login password",
    text: "Your saved passwords and keys stay as they are. Your other computers are signed out.",
    fields: [
      { id: "current", label: "Current password", type: "password" },
      { id: "password", label: "New password", type: "password" },
      { id: "confirm", label: "Type the new password again", type: "password" },
    ],
    ok: "Change password",
    run: async (typed) => {
      await post("/account/password", typed);
      await load(true);
      say("Your login password was changed");
    },
  });

  const showCodes = (title: string, codes: string[], after = "") => ask({
    title, codes, ok: "I’ve saved them",
    text: `${after}Write these down now. Each works once, and they won’t be shown again.`,
  });

  const makeCodes = () => ask({
    title: hasCodes ? "Replace your recovery codes?" : "Make recovery codes",
    text: hasCodes ? "The old codes stop working as soon as the new ones are made." : "One code gets you back in if you forget your login password.",
    fields: [LOGIN],
    ok: "Make new codes",
    run: async (typed) => {
      showCodes("Your new recovery codes", (await post<{ codes: string[] }>("/auth/recovery-codes", typed)).codes);
      reload();
    },
  });

  const backup = (replace: boolean) => ask({
    title: replace ? "Change the backup passphrase" : "Add a backup",
    text: `Choose a passphrase of at least 12 characters. You’ll need it with the kit file on a new computer.${replace ? " Your earlier backups stop working." : ""}`,
    fields: [LOGIN, ...passphrase("New backup passphrase", "Type the backup passphrase again")],
    ok: replace ? "Change passphrase" : "Create backup",
    busy: "Locking the backup. This takes a few seconds.",
    run: async (typed) => {
      const { kit } = await post<{ kit: string }>("/account/backup", { ...typed, replace });
      say(`Backup made. The kit file is ${kit}`);
      reload();
    },
  });

  const check = () => ask({
    title: "Check your backup",
    text: "This opens the backup and compares its key with the one in use. Nothing changes.",
    fields: [{ id: "passphrase", label: "Backup passphrase", type: "password" }, { id: "kit", label: "Kit file (optional)", type: "file", optional: true }],
    ok: "Check",
    busy: "Opening the backup. This takes a few seconds.",
    run: async (typed) => {
      await post("/account/backup/check", typed);
      say("The backup works");
      reload();
    },
  });

  const replaceKey = () => ask({
    title: "Replace your vault key?",
    text: "Old backups and recovery codes stop working, and your other computers are signed out. Either all of it happens or none of it.",
    fields: [LOGIN, ...passphrase("New backup passphrase", "Type the backup passphrase again")],
    ok: "Replace key",
    busy: "Locking every item with the new key. Keep this page open.",
    run: async (typed) => {
      const done = await post<{ codes: string[]; kit: string | null; warnings: string[] }>("/account/rotate-key", typed);
      const kit = done.kit ? `Your new kit file is ${done.kit}. ` : "";
      showCodes("Vault key replaced. Save your new codes", done.codes, [...done.warnings, kit].filter(Boolean).join(" ") + (kit ? "" : " "));
      load(true);
      reload();
    },
  });

  const exportAll = () => ask({
    title: "Export your vault",
    text: "The file is encrypted with this passphrase. You need the same one to import it.",
    fields: [LOGIN, ...passphrase("Passphrase for the file", "Type the file passphrase again")],
    ok: "Export",
    busy: "Reading every item.",
    run: async (typed) => {
      const { file, items, skipped } = await post<{ file: string; items: number; skipped: string[] }>("/account/export", typed);
      say(`${items} items saved to ${file}${skipped.length ? `. Could not open: ${skipped.join(", ")}` : ""}`);
    },
  });

  const importAll = () => ask({
    title: "Import a file",
    text: "Items you already have are left as they are.",
    fields: [{ id: "file", label: "Export file", type: "file" }, { id: "passphrase", label: "Passphrase", type: "password", optional: true }],
    ok: "Import",
    busy: "Saving each item.",
    run: async (typed) => {
      const { added, existing, failed } = await post<{ added: number; existing: number; failed: string[] }>("/account/import", typed);
      await load(true);
      const parts = [`${added} added`, existing && `${existing} already there`, failed.length && `could not save ${failed.join(", ")}`];
      say(`Import finished: ${parts.filter(Boolean).join(", ")}`);
    },
  });

  if (!account) return <><h1>Login and recovery</h1><Waiting>Reading your account…</Waiting></>;
  return (
    <>
      <h1>Login and recovery</h1>
      {!hasBackup && !hasCodes && <div className="max-w-4xl"><Notice>If you forget your login password now, nobody can open your vault. Add a backup or make recovery codes first.</Notice></div>}
      <ItemGroup className="max-w-4xl gap-3">
        <Row title="Login password" text="Use a new password for psamvault. Your other computers will need it the next time they sign in.">
          <Button variant="outline" onClick={changePassword}>Change password</Button>
        </Row>
        <Row title="Recovery codes" text={hasCodes ? `${account.codes} of 8 codes left. One code gets you back in if you forget your login password.` : "You have no codes. One code gets you back in if you forget your login password."}>
          <Button variant="outline" onClick={makeCodes}>{hasCodes ? "Make new codes" : "Make codes"}</Button>
        </Row>
        <Row title="Backup for a new computer" text={aboutBackups(account)}>
          {hasBackup && <Button variant="outline" onClick={check}>Check it works</Button>}
          {hasBackup && <Button variant="outline" onClick={() => backup(true)}>Change passphrase</Button>}
          <Button variant="outline" onClick={() => backup(false)}>Add a backup</Button>
        </Row>
        <Row title="Vault key" text="Replace it if a kit file, a recovery code or a computer may be in the wrong hands. Every saved item is locked again with the new key.">
          <Button variant="outline" onClick={replaceKey}>Replace key</Button>
        </Row>
        <Row title="Copy of your vault" text="Save everything to one encrypted file, or bring a file like that back in.">
          <Button variant="outline" onClick={exportAll}>Export</Button>
          <Button variant="outline" onClick={importAll}>Import</Button>
        </Row>
      </ItemGroup>
    </>
  );
}

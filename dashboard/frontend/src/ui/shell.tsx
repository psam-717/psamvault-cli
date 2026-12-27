"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { post } from "@/state/api";
import { shade } from "@/state/look";
import { useVault } from "@/state/vault";
import { Icon, type IconName } from "./icon";
import { SignIn } from "./sign-in";

type Place = { to: string; label: string; icon: IconName; count?: number };

export function useSignOut() {
  const { ask, signedOut } = useVault();
  const router = useRouter();
  return () => ask({
    title: "Sign out?",
    text: "You'll need your login password to open the vault again. Agents on this computer lose access too.",
    ok: "Sign out",
    run: async () => {
      await post("/logout");
      signedOut();
      router.replace("/");
    },
  });
}

export function Shell({ children }: { children: ReactNode }) {
  const vault = useVault();
  const { status, why, look, setLook, load } = vault;
  const here = usePathname();
  const [slim, setSlim] = useState(false);
  const signOut = useSignOut();
  useEffect(() => setSlim(localStorage.getItem("psamvault-menu") === "slim"), []);

  if (status === "signed-out") return <div className="app"><SignIn why={why} /></div>;
  if (status === "closed") return <Middle title="Open this from the terminal" text="Each time you run pv dashboard, it opens this page with a new code. Run it again to go on." />;
  if (status === "broken") {
    return <Middle title="The vault did not open" text={why}><button type="button" className="btn pri" onClick={() => load(true)}>Try again</button></Middle>;
  }

  const ready = status === "open";
  const places: Place[][] = [
    [
      { to: "/", label: "Passwords", icon: "site", count: ready ? vault.sites.length : undefined },
      { to: "/keys", label: "API keys", icon: "key", count: ready ? vault.keys.length : undefined },
      { to: "/notes", label: "Secure notes", icon: "note", count: vault.notes?.length },
    ],
    [
      { to: "/agents", label: "Connected agents", icon: "agent" },
      { to: "/permissions", label: "Agent permissions", icon: "perm" },
      { to: "/activity", label: "Activity", icon: "log" },
    ],
    [
      { to: "/recovery", label: "Login and recovery", icon: "safe" },
      { to: "/settings", label: "Settings", icon: "settings" },
    ],
  ];
  const fold = () => {
    localStorage.setItem("psamvault-menu", slim ? "open" : "slim");
    setSlim(!slim);
  };
  const other = shade(look) === "dark" ? "light" : "dark";
  const themeLabel = other === "light" ? "Light theme" : "Dark theme";
  // "/dashboard" and "/login" are older addresses of the first page.
  const current = ["/dashboard", "/login"].includes(here) ? "/" : here;

  return (
    <div className="app">
      <div className={`shell${slim ? " slim" : ""}`}>
        <nav className="rail" aria-label="Sections">
          <button type="button" className="fold" onClick={fold} aria-label={slim ? "Open the side menu" : "Collapse the side menu"} aria-expanded={!slim}>
            <Icon name="menu" /><strong className="txt brand">psamvault</strong>
          </button>
          {places.map((group) => (
            <div className="grp" key={group[0].to}>
              {group.map(({ to, label, icon, count }) => (
                <Link key={to} href={to} title={slim ? label : undefined} aria-label={label} aria-current={current === to ? "page" : undefined}>
                  <Icon name={icon} /><span className="txt">{label}</span><span className="txt n">{count}</span>
                </Link>
              ))}
            </div>
          ))}
          <div className="grp end fold">
            <button type="button" title={slim ? themeLabel : undefined} aria-label={themeLabel} onClick={() => setLook({ ...look, mode: other })}>
              <Icon name="theme" /><span className="txt">{themeLabel}</span>
            </button>
            <button type="button" title={slim ? "Sign out" : undefined} aria-label="Sign out" onClick={signOut}>
              <Icon name="out" /><span className="txt">Sign out</span>
            </button>
          </div>
        </nav>
        <main>
          {ready && vault.problems.map((problem) => (
            <div className="note b" key={problem} role="alert">
              <Icon name="bad" className="er" /><span>{problem}</span>
              <button type="button" className="btn sm" onClick={() => load(true)}>Try again</button>
            </div>
          ))}
          {ready ? children : <p className="mut" role="status">Opening your vault…</p>}
        </main>
      </div>
    </div>
  );
}

function Middle({ title, text, children }: { title: string; text: string; children?: ReactNode }) {
  return <div className="middle"><h1>{title}</h1><p className="mut">{text}</p>{children}</div>;
}

"use client";

import { useSignOut } from "@/ui/shell";
import { useAccount } from "@/state/account";
import { type Look, SETS } from "@/state/look";
import { useVault } from "@/state/vault";

const MODES: [Look["mode"], string][] = [["dark", "Dark"], ["light", "Light"], ["system", "Same as computer"]];
const REVEAL = {
  "human-only": "Only you. An agent is refused unless you let it see one item once.",
  strict: "Only you. An agent, or a program psamvault can’t identify, is refused unless you let it see one item once.",
  open: "You and every agent on this computer. To keep agents out, run pv policy set human-only in a terminal.",
};

export default function Settings() {
  const { look, setLook, username, policy, ask } = useVault();
  const [account] = useAccount();
  const signOut = useSignOut();
  return (
    <>
      <h1>Settings</h1>
      <section className="narrow looks">
        <div className="head">
          <div><h2>Theme</h2><p className="mut">Dark and light each keep their own colours.</p></div>
          <div className="wrap" role="group" aria-label="Theme">
            {MODES.map(([mode, label]) => (
              <button type="button" key={mode} className={`btn sm${look.mode === mode ? " pri" : ""}`} aria-pressed={look.mode === mode} onClick={() => setLook({ ...look, mode })}>{label}</button>
            ))}
          </div>
        </div>
        {(["dark", "light"] as const).map((shade) => {
          const label = shade === "dark" ? "Dark colours" : "Light colours";
          return (
            <div className="stack" key={shade}>
              <strong>{label}</strong>
              <div className="sw" role="group" aria-label={label}>
                {SETS.map(([id, name]) => (
                  <button
                    type="button" key={id} className="swb" aria-pressed={look[shade] === id}
                    onClick={() => setLook({ ...look, [shade]: id, mode: look.mode === "system" ? "system" : shade })}
                  >
                    <span className={`swp p${id} ${shade}`}><i /><span><b /><b /><em /></span></span><span className="swn">{name}</span>
                  </button>
                ))}
              </div>
            </div>
          );
        })}
      </section>
      <section className="narrow">
        <div className="line">
          <div><h2>Account</h2><p className="mut">Signed in as {username}{account?.email ? ` (${account.email})` : ""}.</p></div>
          <button type="button" className="btn" onClick={signOut}>Sign out</button>
        </div>
        {policy && <div className="line"><div><h2>Who can see a password in plain text</h2><p className="mut">{REVEAL[policy.reveal]}</p></div></div>}
        {account && (
          <div className="line">
            <div>
              <h2>Version</h2>
              <p className="mut">psamvault {account.version}{account.mcp_version ? ` and psamvault-mcp ${account.mcp_version}` : ""}. To update, run pv upgrade in a terminal.</p>
            </div>
            <button type="button" className="btn" onClick={() => ask({ title: `New in ${account.version}`, text: account.news.join("\n\n"), ok: "Close" })}>What’s new</button>
          </div>
        )}
        <div className="line"><div><h2>Remove psamvault</h2><p className="mut">Run pv uninstall in a terminal. It saves an encrypted copy of your vault first.</p></div></div>
      </section>
    </>
  );
}

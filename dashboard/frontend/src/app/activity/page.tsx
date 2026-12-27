"use client";

import { useEffect, useState } from "react";
import { Icon } from "@/ui/icon";
import { when } from "@/ui/words";
import { get, type Happened } from "@/state/api";
import { useVault } from "@/state/vault";

const TABS: [string, (row: Happened) => boolean][] = [
  ["Everything", () => true],
  ["Agents", (row) => row.who !== "you"],
  ["You", (row) => row.who === "you"],
  ["Refused", (row) => row.tone === "refused"],
];
const who = (row: Happened) => (row.who === "you" ? "You" : row.agent ?? (row.who === "agent" ? "An agent" : "A program"));

export default function Activity() {
  const { attempt } = useVault();
  const [rows, setRows] = useState<Happened[] | null>(null);
  const [tab, setTab] = useState(0);
  useEffect(() => { attempt(async () => setRows((await get<{ rows: Happened[] }>("/activity")).rows)); }, [attempt]);
  const shown = rows?.filter(TABS[tab][1]);
  return (
    <>
      <header className="head">
        <h1>Activity</h1>
        <div className="wrap" role="group" aria-label="Which activity to show">
          {TABS.map(([label], index) => (
            <button type="button" key={label} className={`btn sm${tab === index ? " pri" : ""}`} aria-pressed={tab === index} onClick={() => setTab(index)}>{label}</button>
          ))}
        </div>
      </header>
      {!shown ? <p className="mut" role="status">Reading the list…</p> : (
        <div className="scroll">
          <table className="t log">
            <thead><tr><th scope="col">When</th><th scope="col">Who</th><th scope="col">What</th><th scope="col">Password or key</th><th scope="col">Result</th></tr></thead>
            <tbody>
              {shown.map((row, index) => (
                <tr key={`${row.at} ${index}`}>
                  <td className="mut">{when(row.at)}</td><td>{who(row)}</td><td>{row.what}</td><td>{row.entry}</td>
                  <td><span className={`st ${row.tone === "refused" ? "er" : "ok"}`}><Icon name={row.tone === "refused" ? "bad" : "good"} />{row.result}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
          {!shown.length && <p className="mut none">Nothing here yet.</p>}
        </div>
      )}
      <p className="mut">This list never holds a password or key. It is kept only on this computer.</p>
    </>
  );
}

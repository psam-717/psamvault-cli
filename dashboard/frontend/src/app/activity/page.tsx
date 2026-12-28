"use client";

import { ChevronDown, CircleCheck, CircleX } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Empty, EmptyDescription } from "@/components/ui/empty";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Waiting } from "@/ui/bits";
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
const PAGE = 5;

export default function Activity() {
  const { attempt } = useVault();
  const [rows, setRows] = useState<Happened[] | null>(null);
  useEffect(() => { attempt(async () => setRows((await get<{ rows: Happened[] }>("/activity")).rows)); }, [attempt]);
  return (
    <Tabs defaultValue={TABS[0][0]} className="gap-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1>Activity</h1>
        <TabsList aria-label="Which activity to show">
          {TABS.map(([label]) => <TabsTrigger key={label} value={label} className="rounded-full px-3">{label}</TabsTrigger>)}
        </TabsList>
      </header>
      {TABS.map(([label, wanted]) => (
        <TabsContent key={label} value={label}>
          {rows ? <Log rows={rows.filter(wanted)} /> : <Waiting>Reading the list…</Waiting>}
        </TabsContent>
      ))}
      <p className="text-muted-foreground">This list never holds a password or key. It is kept only on this computer.</p>
    </Tabs>
  );
}

function Log({ rows }: { rows: Happened[] }) {
  const [shown, setShown] = useState(PAGE);
  const visible = rows.slice(0, shown);
  const more = rows.length - visible.length;
  return (
    <div className="overflow-hidden rounded-2xl border bg-card">
      <Table className="min-w-160">
        <TableHeader>
          <TableRow>
            <TableHead scope="col" className="pl-4">When</TableHead><TableHead scope="col">Who</TableHead><TableHead scope="col">What</TableHead>
            <TableHead scope="col">Password or key</TableHead><TableHead scope="col">Result</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {visible.map((row, index) => (
            <TableRow key={`${row.at} ${index}`} className="row-enter" style={{ animationDelay: `${(index % 5) * 30}ms` }}>
              <TableCell className="pl-4 text-muted-foreground">{when(row.at)}</TableCell><TableCell>{who(row)}</TableCell>
              <TableCell className="whitespace-normal">{row.what}</TableCell><TableCell className="whitespace-normal wrap-anywhere">{row.entry}</TableCell>
              <TableCell>
                {row.tone === "refused"
                  ? <Badge variant="outline" className="text-destructive"><CircleX data-icon="inline-start" />{row.result}</Badge>
                  : <Badge variant="outline" className="text-good"><CircleCheck data-icon="inline-start" />{row.result}</Badge>}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {!rows.length && <Empty><EmptyDescription>Nothing here yet.</EmptyDescription></Empty>}
      {more > 0 && (
        <div className="border-t p-2">
          <Button type="button" variant="ghost" size="sm" className="w-full" onClick={() => setShown((count) => count + PAGE)}>
            See more <ChevronDown data-icon="inline-end" />
          </Button>
        </div>
      )}
    </div>
  );
}

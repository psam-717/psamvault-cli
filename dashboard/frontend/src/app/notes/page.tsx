"use client";

import { type Item, SecretField, SecretPage } from "@/ui/secret-page";
import { api, at, post, type Note } from "@/state/api";
import { useVault } from "@/state/vault";

const WORDS = {
  title: "Secure notes", search: "Search secure notes", add: "Add note", name: "Title", second: "Category",
  secret: "Note", noun: "note", empty: "No notes yet. Use them for Wi-Fi passwords, SSH keys or codes.",
};

export default function Notes() {
  const { notes, setNotes } = useVault();
  if (!notes) return <><h1>{WORDS.title}</h1><p className="mut" role="status">Reading your notes…</p></>;
  const items = notes.map((note): Item => ({
    name: note.title, title: note.title, second: note.category, updated: note.updated_at, notes: false,
  }));
  const keep = (row: Note) => setNotes((rows) => [row, ...rows.filter((note) => note.title !== row.title)]);

  return (
    <SecretPage
      words={WORDS} items={items} kind="notes" secretField="content"
      forget={(name) => setNotes((rows) => rows.filter((note) => note.title !== name))}
      form={(item) => (
        <>
          {!item && <label className="lab">Title<input className="in" name="title" placeholder="home-wifi" required autoComplete="off" /></label>}
          <label className="lab">Category (optional)<input className="in" name="category" defaultValue={item?.second} autoComplete="off" /></label>
          <SecretField label="Note" old={Boolean(item)} rows={6} />
        </>
      )}
      save={async ({ secret, ...typed }, item) => {
        if (item) {
          keep(await api<Note>("PATCH", at("notes", item.name), { ...typed, content: secret }));
          return item.name;
        }
        // The server keeps titles in small letters.
        const row = await post<Note>("/notes", { ...typed, title: typed.title.trim().toLowerCase(), content: secret });
        keep(row);
        return row.title;
      }}
    />
  );
}

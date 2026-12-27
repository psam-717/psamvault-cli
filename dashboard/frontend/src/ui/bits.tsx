"use client";

// Small pieces that several pages share, each made of shadcn/ui components.

import { CircleX, SearchIcon, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { useId, type ComponentProps, type ReactNode } from "react";
import { Alert, AlertAction, AlertDescription } from "@/components/ui/alert";
import { Button, buttonVariants } from "@/components/ui/button";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from "@/components/ui/item";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

export const Lead = ({ title, children }: { title: string; children: ReactNode }) => (
  <header className="grid gap-1.5">
    <h1>{title}</h1>
    <p className="max-w-[68ch] text-muted-foreground">{children}</p>
  </header>
);

export function Notice({ tone = "warn", action, children }: { tone?: "warn" | "bad"; action?: ReactNode; children: ReactNode }) {
  const Icon = tone === "bad" ? CircleX : TriangleAlert;
  return (
    <Alert
      role={tone === "bad" ? "alert" : "note"}
      className={cn("rounded-2xl has-data-[slot=alert-action]:pr-32", tone === "bad" ? "border-destructive/30 bg-bad-soft *:[svg]:text-destructive" : "border-warn/30 bg-warn-soft *:[svg]:text-warn")}
    >
      <Icon />
      <AlertDescription className="text-foreground">{children}</AlertDescription>
      {action && <AlertAction className="top-1.5">{action}</AlertAction>}
    </Alert>
  );
}

/** Grey bars in place of a list that is still on its way. */
export const Waiting = ({ children, rows = 5 }: { children: string; rows?: number }) => (
  <div role="status" className="grid gap-3">
    <span className="sr-only">{children}</span>
    {Array.from({ length: rows }, (_, row) => <Skeleton key={row} className="h-12 rounded-xl" />)}
  </div>
);

export function Search({ label, value, change }: { label: string; value: string; change: (text: string) => void }) {
  return (
    <InputGroup className="w-full sm:w-64">
      <InputGroupInput type="search" aria-label={label} placeholder={label} value={value} onChange={(event) => change(event.target.value)} />
      <InputGroupAddon><SearchIcon /></InputGroupAddon>
    </InputGroup>
  );
}

export const LinkButton = (props: ComponentProps<typeof Link>) => <Link className={cn(buttonVariants({ variant: "outline", size: "sm" }))} {...props} />;

/** A round button with only an icon. Its name shows on hover and on focus. */
export function IconButton({ label, tip, children, ...props }: ComponentProps<typeof Button> & { label: string; tip: string }) {
  return (
    <Tooltip>
      <TooltipTrigger render={<Button variant="ghost" size="icon-sm" aria-label={label} {...props} />}>{children}</TooltipTrigger>
      <TooltipContent>{tip}</TooltipContent>
    </Tooltip>
  );
}

/** Something that can be done, with what it means on the left and its buttons on the right. */
export const Row = ({ title, text, children, mono }: { title: ReactNode; text?: ReactNode; children?: ReactNode; mono?: boolean }) => (
  <Item variant="outline" className="bg-card">
    <ItemContent className="basis-72">
      <ItemTitle className={cn("line-clamp-none", mono && "font-mono wrap-anywhere")}>{mono ? title : <h2>{title}</h2>}</ItemTitle>
      {text && <ItemDescription className="line-clamp-none max-w-[62ch]">{text}</ItemDescription>}
    </ItemContent>
    {children && <ItemActions className="flex-wrap">{children}</ItemActions>}
  </Item>
);

export type Blank = { id: string; label: string; type?: "text" | "password" | "file" | "email" | "url"; optional?: boolean };

type LineProps = Omit<ComponentProps<typeof Input>, "id" | "name"> & { label: string; name: string; /** Across from the label. */ side?: ReactNode };

/** A label with a one-line field. Nothing typed here is kept or corrected by the browser. */
export function Line({ label, side, ...input }: LineProps) {
  const id = useId();
  return (
    <Field>
      <div className="flex items-center justify-between gap-3"><FieldLabel htmlFor={id}>{label}</FieldLabel>{side}</div>
      <Input id={id} autoComplete="off" autoCapitalize="none" spellCheck={false} {...input} />
    </Field>
  );
}

export const BlankLine = ({ id, label, type = "text", optional, ...rest }: Blank & Pick<LineProps, "autoFocus" | "side">) => (
  <Line label={label} name={id} type={type} required={!optional} accept={type === "file" ? ".json,application/json" : undefined} {...rest} />
);


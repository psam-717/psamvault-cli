"use client";

import {
  Bot, History, KeyRound, LockKeyhole, LogOut, type LucideIcon, Moon, Settings, ShieldCheck, SlidersHorizontal, StickyNote, Sun,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import {
  Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuBadge, SidebarMenuButton, SidebarMenuItem,
  SidebarProvider, SidebarTrigger, useSidebar,
} from "@/components/ui/sidebar";
import { TooltipProvider } from "@/components/ui/tooltip";
import { post } from "@/state/api";
import { shade } from "@/state/look";
import { useVault } from "@/state/vault";
import { Notice, Waiting } from "./bits";
import { Logo } from "./logo";
import { SignIn } from "./sign-in";

type Place = { to: string; label: string; icon: LucideIcon; count?: number };
const FOLD = "psamvault-menu";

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
  const { status, why, problems, load } = useVault();
  const [open, setOpen] = useState(true);
  useEffect(() => setOpen(localStorage.getItem(FOLD) !== "slim"), []);

  if (status === "signed-out") return <SignIn why={why} />;
  if (status === "closed") return <Middle title="Open this from the terminal" text="Each time you run pv dashboard, it opens this page with a new code. Run it again to go on." />;
  if (status === "broken") return <Middle title="The vault did not open" text={why}><Button onClick={() => load(true)}>Try again</Button></Middle>;

  const fold = (next: boolean) => {
    localStorage.setItem(FOLD, next ? "open" : "slim");
    setOpen(next);
  };
  return (
    <TooltipProvider delay={300}>
      <SidebarProvider open={open} onOpenChange={fold}>
        <Menu />
        <SidebarInset className="min-w-0">
          <div className="flex items-center gap-2 border-b px-3 py-2 md:hidden">
            <SidebarTrigger aria-label="Open the side menu" />
            <Logo className="size-5 shrink-0 text-[#22c55e]" />
            <strong className="font-semibold">psamvault</strong>
          </div>
          <div className="grid grid-cols-[minmax(0,1fr)] content-start gap-6 px-4 pt-6 pb-20 md:px-8 md:pt-8">
            {status === "open" && problems.map((problem) => (
              <Notice key={problem} tone="bad" action={<Button size="sm" variant="outline" onClick={() => load(true)}>Try again</Button>}>{problem}</Notice>
            ))}
            {status === "open" ? children : <Waiting>Opening your vault…</Waiting>}
          </div>
        </SidebarInset>
      </SidebarProvider>
    </TooltipProvider>
  );
}

function Menu() {
  const { status, sites, keys, notes, look, setLook } = useVault();
  const { state, isMobile, setOpenMobile } = useSidebar();
  const signOut = useSignOut();
  const here = usePathname();
  // "/dashboard" and "/login" are older addresses of the first page.
  const current = ["/dashboard", "/login"].includes(here) ? "/" : here;
  const ready = status === "open";
  const places: Place[][] = [
    [
      { to: "/", label: "Passwords", icon: LockKeyhole, count: ready ? sites.length : undefined },
      { to: "/keys", label: "API keys", icon: KeyRound, count: ready ? keys.length : undefined },
      { to: "/notes", label: "Secure notes", icon: StickyNote, count: notes?.length },
    ],
    [
      { to: "/agents", label: "Connected agents", icon: Bot },
      { to: "/permissions", label: "Agent permissions", icon: SlidersHorizontal },
      { to: "/activity", label: "Activity", icon: History },
    ],
    [
      { to: "/recovery", label: "Login and recovery", icon: ShieldCheck },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  ];
  const other = shade(look) === "dark" ? "light" : "dark";
  const themeLabel = other === "light" ? "Light theme" : "Dark theme";
  const shut = () => setOpenMobile(false);
  const slim = state === "collapsed" && !isMobile;

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <div className="flex h-9 items-center justify-between gap-2 pl-3 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:pl-0">
          <div className="flex min-w-0 items-center gap-2 group-data-[collapsible=icon]:hidden">
            <Logo className="size-5 shrink-0 text-[#22c55e]" />
            <strong className="truncate text-base font-semibold text-sidebar-accent-foreground">psamvault</strong>
          </div>
          <SidebarTrigger
            className="hover:bg-sidebar-accent hover:text-sidebar-accent-foreground aria-expanded:not-hover:bg-transparent aria-expanded:text-sidebar-accent-foreground dark:hover:bg-sidebar-accent"
            aria-label={slim ? "Open the side menu" : "Collapse the side menu"} aria-expanded={!slim}
          />
        </div>
      </SidebarHeader>
      <SidebarContent role="navigation" aria-label="Sections">
        {places.map((group) => (
          <SidebarGroup key={group[0].to}>
            <SidebarMenu>
              {group.map(({ to, label, icon: Icon, count }) => (
                <SidebarMenuItem key={to}>
                  <SidebarMenuButton
                    className="rounded-full" tooltip={label} isActive={current === to} onClick={shut}
                    render={<Link href={to} aria-label={label} aria-current={current === to ? "page" : undefined} />}
                  >
                    <Icon /><span>{label}</span>
                  </SidebarMenuButton>
                  {count !== undefined && <SidebarMenuBadge className="right-2 tabular-nums">{count}</SidebarMenuBadge>}
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroup>
        ))}
      </SidebarContent>
      <SidebarFooter>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton className="rounded-full" tooltip={themeLabel} aria-label={themeLabel} onClick={() => setLook({ ...look, mode: other })}>
              {other === "light" ? <Sun /> : <Moon />}<span>{themeLabel}</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
          <SidebarMenuItem>
            <SidebarMenuButton className="rounded-full" tooltip="Sign out" aria-label="Sign out" onClick={() => { shut(); signOut(); }}><LogOut /><span>Sign out</span></SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
    </Sidebar>
  );
}

const Middle = ({ title, text, children }: { title: string; text: string; children?: ReactNode }) => (
  <main className="flex min-h-svh">
    <Empty>
      <EmptyHeader>
        <EmptyTitle><h1 className="text-xl">{title}</h1></EmptyTitle>
        <EmptyDescription>{text}</EmptyDescription>
      </EmptyHeader>
      {children && <EmptyContent>{children}</EmptyContent>}
    </Empty>
  </main>
);

import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import "@fontsource-variable/schibsted-grotesk/wght.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "./themes.css";
import "./page.css";
import { Shell } from "@/ui/shell";
import { EARLY } from "@/state/look";
import { VaultProvider } from "@/state/vault";

export const metadata: Metadata = { title: "psamvault", description: "Your vault, on this computer" };
export const viewport: Viewport = { width: "device-width", initialScale: 1 };

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="pB dark" suppressHydrationWarning>
      <head><script dangerouslySetInnerHTML={{ __html: EARLY }} /></head>
      <body>
        <VaultProvider><Shell>{children}</Shell></VaultProvider>
      </body>
    </html>
  );
}

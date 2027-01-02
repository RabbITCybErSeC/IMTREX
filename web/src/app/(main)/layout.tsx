"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { AppSidebar } from "@/app/(main)/_components/sidebar/app-sidebar";
import { GlobalCompanySwitcher } from "@/components/global-company-switcher";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import {
  SIDEBAR_COLLAPSIBLE_VALUES,
  SIDEBAR_VARIANT_VALUES,
  type SidebarCollapsible,
  type SidebarVariant,
} from "@/lib/preferences/layout";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { cn } from "@/lib/utils";

import { MainContent } from "./_components/main-content";

// Reads a layout-critical preference from the browser cookie (falls back to the
// default during static-export prerender where document is unavailable). Kept
// fully client-side so the app can be statically exported — no Server Actions /
// next/headers.
function readPref<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  if (typeof document === "undefined") return fallback;
  const value = getClientCookie(key);
  return value && (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
}

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  // Client-side auth gate — replaces the Next proxy/middleware that static export
  // disables. No token → bounce to /login; render nothing until confirmed so no
  // protected UI (or its API calls) flashes for a logged-out visitor.
  const [authed, setAuthed] = React.useState(false);
  React.useEffect(() => {
    if (auth.getToken()) {
      setAuthed(true);
    } else {
      // When the client-side guard decides we are not logged in, the cookie has to be cleared too: otherwise proxy.ts
      // redirects us from /login back to the main UI purely because "the cookie exists", bouncing back and forth with this guard
      // into an infinite redirect -> a blank page (triggered when the cookie and localStorage disagree).
      auth.clearToken();
      window.location.href = "/login";
    }
  }, []);

  const defaultOpen = typeof document === "undefined" ? true : getClientCookie("sidebar_state") !== "false";
  const variant = readPref<SidebarVariant>(
    "sidebar_variant",
    SIDEBAR_VARIANT_VALUES,
    PREFERENCE_DEFAULTS.sidebar_variant,
  );
  const collapsible = readPref<SidebarCollapsible>(
    "sidebar_collapsible",
    SIDEBAR_COLLAPSIBLE_VALUES,
    PREFERENCE_DEFAULTS.sidebar_collapsible,
  );

  if (!authed) return null;

  return (
    <>
      <style>{`
        :root[data-theme-preset="neon"] {
          --radius: 0.75rem;
          --background: oklch(0.97 0.03 320);
          --foreground: oklch(0.2 0.08 300);
          --card: oklch(0.99 0.015 320);
          --card-foreground: oklch(0.2 0.08 300);
          --popover: oklch(0.99 0.015 320);
          --popover-foreground: oklch(0.2 0.08 300);
          --primary: oklch(0.62 0.28 330);
          --primary-foreground: oklch(0.99 0.01 320);
          --secondary: oklch(0.92 0.09 195);
          --secondary-foreground: oklch(0.2 0.08 300);
          --muted: oklch(0.95 0.03 300);
          --muted-foreground: oklch(0.48 0.08 300);
          --accent: oklch(0.9 0.12 195);
          --accent-foreground: oklch(0.18 0.08 300);
          --destructive: oklch(0.62 0.24 25);
          --border: oklch(0.85 0.08 320);
          --input: oklch(0.9 0.06 320);
          --ring: oklch(0.62 0.28 330);
          --chart-1: oklch(0.68 0.26 330);
          --chart-2: oklch(0.7 0.2 195);
          --chart-3: oklch(0.66 0.24 275);
          --chart-4: oklch(0.78 0.2 120);
          --chart-5: oklch(0.7 0.22 50);
          --sidebar: oklch(0.95 0.05 320);
          --sidebar-foreground: oklch(0.2 0.08 300);
          --sidebar-primary: oklch(0.62 0.28 330);
          --sidebar-primary-foreground: oklch(0.99 0.01 320);
          --sidebar-accent: oklch(0.9 0.12 195);
          --sidebar-accent-foreground: oklch(0.18 0.08 300);
          --sidebar-border: oklch(0.85 0.08 320);
          --sidebar-ring: oklch(0.62 0.28 330);
        }
        .dark:root[data-theme-preset="neon"] {
          --background: oklch(0.16 0.06 300);
          --foreground: oklch(0.96 0.03 320);
          --card: oklch(0.21 0.07 300);
          --card-foreground: oklch(0.96 0.03 320);
          --popover: oklch(0.21 0.07 300);
          --popover-foreground: oklch(0.96 0.03 320);
          --primary: oklch(0.72 0.27 330);
          --primary-foreground: oklch(0.16 0.06 300);
          --secondary: oklch(0.28 0.12 195);
          --secondary-foreground: oklch(0.96 0.03 320);
          --muted: oklch(0.25 0.07 300);
          --muted-foreground: oklch(0.78 0.06 320);
          --accent: oklch(0.3 0.14 195);
          --accent-foreground: oklch(0.96 0.03 320);
          --destructive: oklch(0.66 0.24 25);
          --border: oklch(0.35 0.1 320);
          --input: oklch(0.3 0.08 320);
          --ring: oklch(0.72 0.27 330);
          --chart-1: oklch(0.72 0.27 330);
          --chart-2: oklch(0.74 0.2 195);
          --chart-3: oklch(0.7 0.24 275);
          --chart-4: oklch(0.8 0.2 120);
          --chart-5: oklch(0.74 0.22 50);
          --sidebar: oklch(0.19 0.07 300);
          --sidebar-foreground: oklch(0.96 0.03 320);
          --sidebar-primary: oklch(0.72 0.27 330);
          --sidebar-primary-foreground: oklch(0.16 0.06 300);
          --sidebar-accent: oklch(0.3 0.14 195);
          --sidebar-accent-foreground: oklch(0.96 0.03 320);
          --sidebar-border: oklch(0.35 0.1 320);
          --sidebar-ring: oklch(0.72 0.27 330);
        }
      `}</style>
      <SidebarProvider
        defaultOpen={defaultOpen}
        style={
          {
            "--sidebar-width": "calc(var(--spacing) * 68)",
          } as React.CSSProperties
        }
      >
        <AppSidebar variant={variant} collapsible={collapsible} />
        <div className="fixed top-12 left-2 z-30 hidden w-[calc(var(--sidebar-width)-1rem)] md:block">
          <GlobalCompanySwitcher className="rounded-md border bg-sidebar p-1.5 shadow-sm" />
        </div>
        <SidebarInset
          className={cn(
            "[html[data-content-layout=centered]_&>*]:mx-auto",
            "[html[data-content-layout=centered]_&>*]:w-full",
            "[html[data-content-layout=centered]_&>*]:max-w-screen-2xl",
            "peer-data-[variant=inset]:border",
            "[--dashboard-header-height:--spacing(12)]",
            "min-w-0 overflow-x-hidden",
          )}
        >
          <MainContent>{children}</MainContent>
        </SidebarInset>
      </SidebarProvider>
    </>
  );
}

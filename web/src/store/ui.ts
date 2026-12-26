// Shared UI state that is not server data and not part of the URL: theme,
// sidebar, whether the search box is open, which timeline entries are
// expanded. Server data stays in TanStack Query; filters stay in the URL.
import { create } from "zustand";
import { persist } from "zustand/middleware";

export type Theme = "dark" | "light" | "system";

interface UIState {
  theme: Theme;
  setTheme: (t: Theme) => void;
  sidebarOpen: boolean;
  setSidebarOpen: (open: boolean) => void;
  searchOpen: boolean;
  setSearchOpen: (open: boolean) => void;
  expanded: Record<string, boolean>;
  toggleExpanded: (id: string) => void;
}

export const useUI = create<UIState>()(
  persist(
    (set) => ({
      theme: "dark",
      setTheme: (theme) => set({ theme }),
      sidebarOpen: true,
      setSidebarOpen: (sidebarOpen) => set({ sidebarOpen }),
      searchOpen: false,
      setSearchOpen: (searchOpen) => set({ searchOpen }),
      expanded: {},
      toggleExpanded: (id) => set((s) => ({ expanded: { ...s.expanded, [id]: !s.expanded[id] } })),
    }),
    {
      name: "simple-change.ui",
      // Only the preferences survive a reload.
      partialize: (s) => ({ theme: s.theme, sidebarOpen: s.sidebarOpen }),
    },
  ),
);

const media = () => window.matchMedia("(prefers-color-scheme: dark)");

export function resolvedTheme(t: Theme): "dark" | "light" {
  if (t === "system") return media().matches ? "dark" : "light";
  return t;
}

// applyTheme sets the class on <html>. Dark is the default, written into
// index.html, so the first paint is dark before any script runs.
export function applyTheme(t: Theme): void {
  document.documentElement.classList.toggle("dark", resolvedTheme(t) === "dark");
}

export function watchTheme(): () => void {
  applyTheme(useUI.getState().theme);
  const unsub = useUI.subscribe((s, prev) => {
    if (s.theme !== prev.theme) applyTheme(s.theme);
  });
  const mq = media();
  const onChange = () => {
    if (useUI.getState().theme === "system") applyTheme("system");
  };
  mq.addEventListener("change", onChange);
  return () => {
    unsub();
    mq.removeEventListener("change", onChange);
  };
}

import { Check } from "lucide-react";
import { create } from "zustand";

// A single small toast at the bottom of the screen ("Copied").
interface ToastState {
  text: string | null;
  show: (text: string) => void;
}
let timer: ReturnType<typeof setTimeout> | undefined;
export const useToast = create<ToastState>()((set) => ({
  text: null,
  show: (text) => {
    clearTimeout(timer);
    set({ text });
    timer = setTimeout(() => set({ text: null }), 1600);
  },
}));

export function Toaster() {
  const text = useToast((s) => s.text);
  if (!text) return null;
  return (
    <div role="status" aria-live="polite" className="pop-in fixed bottom-4 left-1/2 z-[100] -translate-x-1/2 rounded-xl bg-foreground px-3 py-2 text-sm text-background shadow-card">
      <span className="flex items-center gap-2">
        <Check className="size-4" aria-hidden /> {text}
      </span>
    </div>
  );
}

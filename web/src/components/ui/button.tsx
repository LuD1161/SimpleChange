import { Button as BaseButton } from "@base-ui/react/button";
import type { ComponentProps } from "react";
import { cn } from "@/lib/format";

type Variant = "default" | "ghost" | "outline";
type Size = "sm" | "md" | "icon";

const variants: Record<Variant, string> = {
  default: "bg-brand text-brand-foreground hover:opacity-90",
  ghost: "hover:bg-muted text-foreground",
  outline: "border border-border bg-card hover:bg-muted",
};
const sizes: Record<Size, string> = {
  sm: "h-7 px-2.5 text-xs",
  md: "h-8 px-3 text-sm",
  icon: "size-8",
};

export function Button({
  className,
  variant = "outline",
  size = "md",
  ...props
}: ComponentProps<typeof BaseButton> & { variant?: Variant; size?: Size }) {
  return (
    <BaseButton
      className={cn(
        "inline-flex items-center justify-center gap-1.5 rounded-[var(--radius-base)] font-medium whitespace-nowrap transition-colors duration-150 disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
        variants[variant],
        sizes[size],
        className,
      )}
      {...props}
    />
  );
}

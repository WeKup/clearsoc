import type { HTMLAttributes } from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/cn";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-badge px-2 py-0.5 text-caption font-medium transition-[box-shadow,background-color] duration-small ease-out",
  {
    variants: {
      variant: {
        // Les badges de sévérité portent un léger glow de leur couleur.
        critical:
          "bg-severity-critical/10 text-severity-critical shadow-glow-critical",
        warning:
          "bg-severity-warning/10 text-severity-warning shadow-glow-warning",
        safe: "bg-severity-safe/10 text-severity-safe shadow-glow-safe",
        info: "bg-severity-info/10 text-severity-info shadow-glow-info",
        neutral: "bg-bg-subtle text-fg-secondary",
      },
    },
    defaultVariants: { variant: "neutral" },
  },
);

export interface BadgeProps
  extends HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <span className={cn(badgeVariants({ variant }), className)} {...props} />
  );
}

export { badgeVariants };

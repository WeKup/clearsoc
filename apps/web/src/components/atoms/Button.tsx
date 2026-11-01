"use client";

import { forwardRef, type MouseEvent, type ReactNode } from "react";
import { motion, type HTMLMotionProps } from "framer-motion";
import { cva, type VariantProps } from "class-variance-authority";
import { Loader2 } from "lucide-react";
import { cn } from "@/lib/cn";
import { scalePress } from "@/utils/motion";

const buttonVariants = cva(
  [
    // 13px / 500 : discret, façon Linear
    "inline-flex select-none items-center justify-center gap-2 whitespace-nowrap rounded-control border text-body-sm font-medium",
    // Le transform (tap) est géré par Framer Motion ; le CSS ne gère que le reste.
    "transition-[box-shadow,background-color,border-color,color,opacity] duration-micro ease-out",
    // Focus visible : anneau blanc 30 %, décalé du fond
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/30 focus-visible:ring-offset-2 focus-visible:ring-offset-bg",
    // Disabled : opacité 0.3 + curseur interdit (pas de pointer-events-none, sinon le curseur ne s'affiche pas)
    "disabled:cursor-not-allowed disabled:opacity-30",
    "aria-busy:cursor-progress",
  ],
  {
    variants: {
      variant: {
        // #E8E8E8 au repos ; au survol il s'éclaircit (#FAFAFA) + halo. Pas de scale.
        primary:
          "border-transparent bg-btn-primary text-bg enabled:hover:bg-btn-primary-hover enabled:hover:shadow-button",
        // Transparent, bordure #333
        secondary:
          "border-line-strong bg-transparent text-fg enabled:hover:bg-bg-subtle",
        // Transparent, bordure et texte rouges (la seule couleur hors sévérité)
        danger:
          "border-severity-critical/20 bg-transparent text-severity-critical enabled:hover:bg-severity-critical/10",
      },
      size: {
        sm: "px-3 py-1.5",
        md: "px-4 py-2",
        lg: "h-11 px-5 py-2", // cible tactile 44px
      },
    },
    defaultVariants: { variant: "primary", size: "md" },
  },
);

/** Tant qu'un bouton charge, il reste lisible : ghost, bordure #333, texte #888. */
const LOADING_CLASSES =
  "border-line-strong bg-transparent text-fg-secondary enabled:hover:bg-transparent enabled:hover:shadow-none";

export interface ButtonProps
  extends Omit<HTMLMotionProps<"button">, "children">,
    VariantProps<typeof buttonVariants> {
  children?: ReactNode;
  /** Affiche un spinner blanc et bloque les actions ; annoncé via aria-busy. */
  loading?: boolean;
  /** Icône décorative à gauche du label (masquée aux lecteurs d'écran). */
  icon?: ReactNode;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      className,
      variant,
      size,
      loading = false,
      icon,
      type = "button",
      disabled,
      onClick,
      children,
      ...props
    },
    ref,
  ) => {
    // Le primary n'a aucun scale (ni hover ni tap) ; le feedback de tap est réservé aux autres variantes.
    const interactive = !disabled && !loading && variant !== "primary" && variant != null;

    // Pas d'attribut disabled pendant le chargement (le bouton reste lisible et focusable),
    // donc on neutralise le clic nous-mêmes.
    const handleClick = (event: MouseEvent<HTMLButtonElement>) => {
      if (loading) {
        event.preventDefault();
        return;
      }
      onClick?.(event);
    };

    return (
      <motion.button
        ref={ref}
        type={type}
        disabled={disabled}
        aria-busy={loading || undefined}
        onClick={handleClick}
        className={cn(
          buttonVariants({ variant, size }),
          loading && LOADING_CLASSES,
          className,
        )}
        {...(interactive ? scalePress : {})}
        {...props}
      >
        {loading ? (
          <Loader2
            aria-hidden="true"
            className="size-4 animate-spin text-fg motion-reduce:animate-none"
          />
        ) : icon ? (
          <span aria-hidden="true" className="inline-flex size-4 items-center justify-center">
            {icon}
          </span>
        ) : null}
        {children}
      </motion.button>
    );
  },
);
Button.displayName = "Button";

export { buttonVariants };

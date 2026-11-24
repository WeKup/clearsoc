import { forwardRef, useId, type SelectHTMLAttributes } from "react";
import { cn } from "@/lib/cn";
import { controlClasses, describedBy, Field } from "./Field";

export interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label?: string;
  hint?: string;
  error?: string;
  mono?: boolean;
}

/** Liste fermée (région…) : `<select>` natif, mêmes styles et même Field que l'Input. */
export const Select = forwardRef<HTMLSelectElement, SelectProps>(
  ({ className, label, hint, error, mono = false, id, children, ...props }, ref) => {
    const autoId = useId();
    const selectId = id ?? autoId;
    return (
      <Field id={selectId} label={label} hint={hint} error={error}>
        <select
          ref={ref}
          id={selectId}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy(selectId, { hint, error })}
          className={cn(controlClasses, "h-9", mono && "font-mono", className)}
          {...props}
        >
          {children}
        </select>
      </Field>
    );
  },
);
Select.displayName = "Select";

import { forwardRef, useId, type TextareaHTMLAttributes } from "react";
import { cn } from "@/lib/cn";
import { controlClasses, describedBy, Field } from "./Field";

export interface TextareaProps
  extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label?: string;
  hint?: string;
  error?: string;
  /** Logs, commandes, payloads : Geist Mono. */
  mono?: boolean;
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(
  (
    { className, label, hint, error, mono = false, id, rows = 4, ...props },
    ref,
  ) => {
    const autoId = useId();
    const textareaId = id ?? autoId;
    return (
      <Field id={textareaId} label={label} hint={hint} error={error}>
        <textarea
          ref={ref}
          id={textareaId}
          rows={rows}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy(textareaId, { hint, error })}
          className={cn(
            controlClasses,
            "min-h-[96px] resize-y py-2",
            mono && "font-mono",
            className,
          )}
          {...props}
        />
      </Field>
    );
  },
);
Textarea.displayName = "Textarea";

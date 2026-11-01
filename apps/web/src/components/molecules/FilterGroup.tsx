"use client";

import { cn } from "@/lib/cn";

export interface FilterOption<T extends string> {
  value: T;
  label: string;
}

interface FilterGroupProps<T extends string> {
  label: string;
  options: FilterOption<T>[];
  value: T;
  onChange: (value: T) => void;
}

/** Groupe de boutons ghost ; le filtre actif a un fond blanc à 6 %. */
export function FilterGroup<T extends string>({
  label,
  options,
  value,
  onChange,
}: FilterGroupProps<T>) {
  return (
    <div role="group" aria-label={label} className="flex shrink-0 items-center gap-1">
      <span aria-hidden="true" className="mr-1 text-caption font-medium text-fg-secondary">
        {label}
      </span>
      {options.map((option) => {
        const active = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(option.value)}
            className={cn(
              "rounded-control px-2.5 py-1 text-body-sm font-medium transition-[color,background-color,transform] duration-micro ease-out active:scale-[0.98]",
              "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50",
              active
                ? "bg-white/[0.06] text-fg"
                : "text-fg-secondary hover:bg-white/[0.03] hover:text-fg",
            )}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}

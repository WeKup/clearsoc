import { Info, OctagonAlert, ShieldCheck, TriangleAlert, type LucideIcon } from "lucide-react";
import { Badge } from "@/components/atoms/Badge";
import { SEVERITY_LABEL, type Severity } from "@/lib/severity";

const SEVERITY_ICON: Record<Severity, LucideIcon> = {
  critical: OctagonAlert,
  warning: TriangleAlert,
  safe: ShieldCheck,
  info: Info,
};

interface SeverityBadgeProps {
  severity: Severity;
  className?: string;
}

/** Icône + label + glow : la sévérité n'est jamais portée par la couleur seule. */
export function SeverityBadge({ severity, className }: SeverityBadgeProps) {
  const Icon = SEVERITY_ICON[severity];
  return (
    <Badge variant={severity} className={className}>
      <Icon aria-hidden="true" className="size-3" strokeWidth={2.25} />
      {SEVERITY_LABEL[severity]}
    </Badge>
  );
}

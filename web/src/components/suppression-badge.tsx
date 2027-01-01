import { ShieldBan, type LucideIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

/**
 * Finding-level suppression badge — only renders when the finding is suppressed.
 * Icon + colour + label; colour is never the only signal (RNF-05).
 * Derived from `finding.status === "suppressed"` and `finding.suppression` details.
 */
export function SuppressionBadge({
  status,
  suppression,
}: {
  status: string;
  suppression: { scope: string; reason: string | null } | null;
}) {
  if (status !== "suppressed" || !suppression) return null;

  const scopeLabel = suppression.scope === "global" ? "Global" : "Single";
  const reasonText = suppression.reason ?? "No reason given";

  return (
    <Badge variant="outline" className={cn("gap-1", "text-severity-medium")}>
      <ShieldBan className="size-3" aria-hidden />
      <span>Suppressed ({scopeLabel})</span>
      <span className="text-muted-foreground ml-1">{reasonText}</span>
    </Badge>
  );
}

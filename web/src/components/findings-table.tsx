/**
 * The findings table for a scan (RF-22..RF-24): one expandable row per finding, showing
 * severity, confidence, location, description, remediation, evidence, and CWE links. Every value
 * that came from the scanned site goes through `display`, so a bidirectional override or a
 * zero-width character shows as an escape instead of changing what the text reads as.
 */
"use client";

import { ChevronRight, Shield, ShieldOff } from "lucide-react";
import { Fragment, useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ConfidenceBadge } from "@/components/confidence-badge";
import { SeverityBadge } from "@/components/severity-badge";
import { SuppressionBadge } from "@/components/suppression-badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { cweUrl } from "@/lib/format";
import { isHttpUrl } from "@/lib/links";
import { display } from "@/lib/text";
import { cn } from "@/lib/utils";
import type { FindingOut, LocationOut, SuppressionAction, SuppressionScope } from "@/lib/api";
import { useSuppressFinding } from "@/hooks/use-suppression";

function locationText(location: LocationOut): string {
  const method = location.method || "GET";
  const qualifier = location.param
    ? `param ${location.param}`
    : location.header
      ? `header ${location.header}`
      : location.cookie
        ? `cookie ${location.cookie}`
        : null;
  const text = qualifier ? `${method} ${location.url} · ${qualifier}` : `${method} ${location.url}`;
  return display(text);
}

/**
 * Findings in the exact order the API returns them — the UI never re-sorts (RNF-01).
 * A row expands to its full detail (RF-22).
 */
export function FindingsTable({ findings, scanId }: { findings: FindingOut[]; scanId: number }) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  // Per-row reason, keyed by stable finding id, so an open row's note never leaks into
  // another row's action. Empty means "no reason" (the event is stored with NULL).
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [pendingGlobal, setPendingGlobal] = useState<{
    key: string;
    findingId: number;
    title: string;
    fingerprint: string;
    action: SuppressionAction;
  } | null>(null);
  const suppressMutation = useSuppressFinding(scanId);

  function toggle(key: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function getSuppressionAction(finding: FindingOut): {
    action: SuppressionAction;
    scope: SuppressionScope;
    label: string;
    icon: typeof Shield | typeof ShieldOff;
    variant: "default" | "outline" | "destructive";
  } {
    if (finding.status === "suppressed") {
      const isGlobal = finding.suppression?.scope === "global";
      return {
        action: "unsuppress",
        scope: isGlobal ? "global" : "single",
        label: isGlobal ? "Unsuppress (Global)" : "Unsuppress",
        icon: ShieldOff,
        variant: "outline",
      };
    }
    if (finding.suppression?.scope === "global") {
      // Already globally suppressed — can unsuppress or re-suppress single
      return {
        action: "suppress",
        scope: "single",
        label: "Suppress (Single)",
        icon: Shield,
        variant: "default",
      };
    }
    // Open finding — can suppress single or global
    return {
      action: "suppress",
      scope: "global",
      label: "Suppress (Global)",
      icon: Shield,
      variant: "default",
    };
  }

  function handleSuppress(
    key: string,
    findingId: number,
    action: SuppressionAction,
    scope: SuppressionScope,
  ) {
    if (suppressMutation.isPending) return;
    const reason = reasons[key]?.trim();
    suppressMutation.mutate({
      findingId,
      action,
      scope,
      // Omit the field when blank so the event stores a NULL reason, not "".
      ...(reason ? { reason } : {}),
    });
  }

  function confirmGlobalAction() {
    if (!pendingGlobal || suppressMutation.isPending) return;
    const target = pendingGlobal;
    setPendingGlobal(null);
    handleSuppress(target.key, target.findingId, target.action, "global");
  }

  return (
    <>
      <p className="text-muted-foreground mb-2 text-xs" role="note">
        Severity describes the potential impact; confidence describes how strongly the evidence
        supports the finding. They are independent, so a High-severity finding can have Medium
        confidence.
      </p>
      <Table
        label="Findings"
        containerClassName="rounded-md border border-slate-700/90 bg-[#071421]/90 shadow-xl"
      >
        <TableHeader>
          <TableRow className="bg-[#0b1a29]/90 hover:bg-[#142b3d]">
            <TableHead className="w-8">
              <span className="sr-only">Expand</span>
            </TableHead>
            <TableHead>Severity</TableHead>
            <TableHead>Title</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Check</TableHead>
            <TableHead>Location</TableHead>
            <TableHead>Confidence</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {findings.map((finding, index) => {
            const key = finding.id != null ? String(finding.id) : `${finding.fingerprint}-${index}`;
            const isOpen = expanded.has(key);
            const location = locationText(finding.location);
            const title = display(finding.title);
            const detailId = `finding-detail-${key}`;
            const suppressionInfo = getSuppressionAction(finding);
            return (
              <Fragment key={key}>
                <TableRow className="bg-[#0b1a29]/90 hover:bg-[#142b3d]">
                  <TableCell>
                    {/* The padding grows the touch target from 16 to 44 px; the negative margin
                      keeps the row as tall as before. The title in the name tells 28 buttons
                      apart (a screen reader lists them by name). */}
                    <button
                      type="button"
                      onClick={() => toggle(key)}
                      aria-expanded={isOpen}
                      aria-controls={isOpen ? detailId : undefined}
                      aria-label={`${isOpen ? "Collapse" : "Expand"} finding: ${title}`}
                      className="focus-visible:ring-ring -m-3.5 rounded-sm p-3.5 focus-visible:ring-2 focus-visible:outline-none"
                    >
                      <ChevronRight
                        className={cn("size-4 transition-transform", isOpen && "rotate-90")}
                        aria-hidden
                      />
                    </button>
                  </TableCell>
                  <TableCell>
                    <SeverityBadge severity={finding.severity} />
                  </TableCell>
                  <TableCell className="font-medium">{title}</TableCell>
                  <TableCell>
                    <SuppressionBadge
                      status={finding.status}
                      suppression={finding.suppression ?? null}
                    />
                  </TableCell>
                  <TableCell className="font-mono text-xs">{display(finding.check_id)}</TableCell>
                  <TableCell className="text-muted-foreground max-w-xs truncate" title={location}>
                    {location}
                  </TableCell>
                  <TableCell>
                    <ConfidenceBadge confidence={finding.confidence} />
                  </TableCell>
                </TableRow>
                {isOpen ? (
                  <TableRow id={detailId}>
                    <TableCell colSpan={7} className="bg-[#102438]/90">
                      <div className="space-y-3 py-2 text-sm">
                        <p>{display(finding.description, { multiLine: true })}</p>
                        <div>
                          <span className="font-semibold">Location. </span>
                          <span className="break-all">{location}</span>
                        </div>
                        <div>
                          <span className="font-semibold">Remediation. </span>
                          {display(finding.remediation, { multiLine: true })}
                        </div>
                        {finding.evidence.map((item, index) => (
                          <div key={index}>
                            <div className="text-muted-foreground text-xs font-semibold">
                              {item.label === "occurrences"
                                ? "Total occurrences"
                                : display(item.label)}
                            </div>
                            <pre className="bg-background overflow-x-auto rounded p-2 text-xs">
                              {display(item.content, { multiLine: true })}
                            </pre>
                          </div>
                        ))}
                        {finding.cwe.length > 0 ? (
                          <div className="space-x-2">
                            {finding.cwe.map((id) => (
                              <a
                                key={id}
                                href={cweUrl(id)}
                                target="_blank"
                                rel="noreferrer noopener"
                                className="underline"
                              >
                                CWE-{id}
                              </a>
                            ))}
                          </div>
                        ) : null}
                        {finding.references.length > 0 ? (
                          <ul className="list-inside list-disc">
                            {finding.references.map((href) => (
                              <li key={href}>
                                {isHttpUrl(href) ? (
                                  <a
                                    href={href}
                                    target="_blank"
                                    rel="noreferrer noopener"
                                    className="underline"
                                  >
                                    {href}
                                  </a>
                                ) : (
                                  display(href)
                                )}
                              </li>
                            ))}
                          </ul>
                        ) : null}
                        <div className="space-y-1 pt-2">
                          <Label htmlFor={`reason-${key}`}>
                            Reason <span className="text-muted-foreground">(optional)</span>
                          </Label>
                          <Input
                            id={`reason-${key}`}
                            value={reasons[key] ?? ""}
                            placeholder="Why is this finding suppressed?"
                            onChange={(event) =>
                              setReasons((prev) => ({ ...prev, [key]: event.target.value }))
                            }
                          />
                        </div>
                        <div className="flex items-center gap-2 border-t pt-2">
                          <span className="text-muted-foreground text-xs">Actions:</span>
                          {finding.status === "suppressed" ? (
                            <>
                              <Button
                                variant={suppressionInfo.variant}
                                size="sm"
                                onClick={() => {
                                  if (suppressionInfo.scope === "global") {
                                    setPendingGlobal({
                                      key,
                                      findingId: finding.id,
                                      title,
                                      fingerprint: finding.fingerprint,
                                      action: suppressionInfo.action,
                                    });
                                  } else {
                                    handleSuppress(
                                      key,
                                      finding.id,
                                      suppressionInfo.action,
                                      suppressionInfo.scope,
                                    );
                                  }
                                }}
                                disabled={suppressMutation.isPending}
                              >
                                <suppressionInfo.icon className="mr-1 size-3" aria-hidden />
                                {suppressionInfo.label}
                              </Button>
                              {suppressionInfo.scope === "global" ? (
                                <Button
                                  variant="outline"
                                  size="sm"
                                  onClick={() =>
                                    handleSuppress(key, finding.id, "unsuppress", "single")
                                  }
                                  disabled={suppressMutation.isPending}
                                >
                                  <ShieldOff className="mr-1 size-3" aria-hidden />
                                  Unsuppress (Single)
                                </Button>
                              ) : null}
                            </>
                          ) : (
                            <>
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() =>
                                  handleSuppress(key, finding.id, "suppress", "single")
                                }
                                disabled={suppressMutation.isPending}
                              >
                                <Shield className="mr-1 size-3" aria-hidden />
                                Suppress (Single)
                              </Button>
                              <Button
                                variant="default"
                                size="sm"
                                onClick={() =>
                                  setPendingGlobal({
                                    key,
                                    findingId: finding.id,
                                    title,
                                    fingerprint: finding.fingerprint,
                                    action: "suppress",
                                  })
                                }
                                disabled={suppressMutation.isPending}
                              >
                                <Shield className="mr-1 size-3" aria-hidden />
                                Suppress (Global)
                              </Button>
                            </>
                          )}
                        </div>
                      </div>
                    </TableCell>
                  </TableRow>
                ) : null}
              </Fragment>
            );
          })}
        </TableBody>
      </Table>

      <Dialog
        open={pendingGlobal !== null}
        onOpenChange={(open) => {
          if (!open) setPendingGlobal(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {pendingGlobal?.action === "unsuppress"
                ? "Unsuppress findings globally?"
                : "Suppress finding globally?"}
            </DialogTitle>
            <DialogDescription>
              {pendingGlobal?.action === "unsuppress"
                ? "All findings sharing this fingerprint—including in current and future scans—will be reopened."
                : "All findings sharing this fingerprint—including in current and future scans—may be affected."}
              {pendingGlobal ? (
                <span className="mt-2 block font-mono text-xs">
                  {pendingGlobal.title} ({display(pendingGlobal.fingerprint)})
                </span>
              ) : null}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setPendingGlobal(null)}
              disabled={suppressMutation.isPending}
            >
              Cancel
            </Button>
            <Button
              variant="default"
              onClick={confirmGlobalAction}
              disabled={suppressMutation.isPending}
            >
              {pendingGlobal?.action === "unsuppress"
                ? "Confirm global unsuppression"
                : "Confirm global suppression"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

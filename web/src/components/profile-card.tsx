"use client";

import { Shield, ShieldCheck, AlertTriangle, Check } from "lucide-react";
import { cn } from "@/lib/utils";
import { display } from "@/lib/text";

export type ProfileCardProps = {
  id: "passive_only" | "safe_active" | "advanced_authorized";
  name: string;
  description: string;
  checkCount: number | null;
  activeChecksCount: number | null;
  passiveChecksCount: number | null;
  authRequired: boolean;
  optInStoredXSS: boolean;
  enabledKinds: string[];
  allowedChecks?: string[]; // Full list of check IDs from API
  isSelected: boolean;
  onSelect: (id: "passive_only" | "safe_active" | "advanced_authorized") => void;
  disabled?: boolean;
};

export function ProfileCard({
  id,
  name,
  description,
  checkCount,
  activeChecksCount,
  passiveChecksCount,
  authRequired,
  optInStoredXSS,
  enabledKinds,
  allowedChecks = [],
  isSelected,
  onSelect,
  disabled = false,
}: ProfileCardProps) {
  return (
    <div
      className={cn(
        "relative flex h-full flex-col rounded-xl border-2 transition-all duration-200",
        "focus-within:ring-ring focus-within:ring-2 focus-within:ring-offset-2",
        disabled
          ? "border-border cursor-not-allowed opacity-50"
          : isSelected
            ? "border-primary bg-card/90 shadow-primary/10 shadow-md"
            : "border-border bg-card/90 hover:border-primary/50 hover:bg-accent/70 hover:shadow-sm",
      )}
    >
      {/* Selection indicator */}
      <div className="absolute top-3 right-3 flex items-center justify-center">
        {isSelected ? (
          <Check className="text-primary size-5" aria-hidden="true" />
        ) : (
          <div className="border-border/50 size-5 rounded-full border-2" />
        )}
      </div>

      {/* The card body is one interactive control. It is a plain button (no focusable
          descendants) so `nested-interactive` stays clean; its accessible name is the
          profile name, and the check-list preview below is a sibling, not inside it. */}
      <button
        type="button"
        onClick={() => !disabled && onSelect(id)}
        disabled={disabled}
        aria-pressed={isSelected}
        aria-label={name}
        className="w-full cursor-pointer rounded-t-[10px] p-5 pb-0 text-left focus-visible:outline-none disabled:cursor-not-allowed"
      >
        <div className="mb-3 flex items-start gap-3">
          <div
            className={cn(
              "flex size-10 flex-shrink-0 items-center justify-center rounded-lg",
              id === "passive_only" && "bg-severity-low/10 text-severity-low",
              id === "safe_active" && "bg-severity-medium/10 text-severity-medium",
              id === "advanced_authorized" && "bg-severity-high/10 text-severity-high",
            )}
          >
            {id === "passive_only" && <Shield className="size-5" aria-hidden="true" />}
            {id === "safe_active" && <ShieldCheck className="size-5" aria-hidden="true" />}
            {id === "advanced_authorized" && (
              <AlertTriangle className="size-5" aria-hidden="true" />
            )}
          </div>
          <div className="min-w-0 flex-1">
            <h3 className="truncate text-lg font-semibold">{display(name)}</h3>
            <p className="text-muted-foreground mt-0.5 text-sm">{display(description)}</p>
          </div>
        </div>

        {/* Stats row */}
        <div className="text-muted-foreground mb-3 flex items-center gap-4 text-xs">
          {checkCount !== null ? (
            <span className="flex items-center gap-1">
              <span className="font-mono font-medium">{checkCount}</span>
              <span>checks</span>
            </span>
          ) : (
            <span>Check counts unavailable</span>
          )}
          {passiveChecksCount !== null && passiveChecksCount > 0 && (
            <span className="text-severity-low flex items-center gap-1">
              <span className="font-mono font-medium">{passiveChecksCount}</span>
              <span>passive</span>
            </span>
          )}
          {activeChecksCount !== null && activeChecksCount > 0 && (
            <span className="text-severity-medium flex items-center gap-1">
              <span className="font-mono font-medium">{activeChecksCount}</span>
              <span>active</span>
            </span>
          )}
        </div>

        {/* Capability badges */}
        <div className="mb-3 flex flex-wrap gap-1.5">
          {enabledKinds.length > 0 && (
            <span className="bg-secondary text-secondary-foreground border-border inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs">
              Kinds: {display(enabledKinds.slice(0, 3).join(", "))}
              {enabledKinds.length > 3 && <span> +{enabledKinds.length - 3}</span>}
            </span>
          )}
          {optInStoredXSS && (
            <span className="bg-severity-high/10 text-severity-high border-severity-high/30 inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs">
              Stored XSS opt-in
            </span>
          )}
          {authRequired && (
            <span className="bg-severity-medium/10 text-severity-medium border-severity-medium/30 inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs">
              Authorization required (active)
            </span>
          )}
          {!authRequired && activeChecksCount === 0 && (
            <span className="bg-success/10 text-success border-success/30 inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs">
              No authorization needed
            </span>
          )}
        </div>
      </button>

      {/* Check list preview: a sibling disclosure, kept out of the button so the card
          never nests a focusable element inside another interactive control. */}
      <details className="group mt-4 px-5 pb-4" role="group">
        <summary className="text-muted-foreground flex cursor-pointer items-center gap-1.5 text-xs select-none">
          <span className="flex-1">Show included checks</span>
          <svg
            className="size-3 transition-transform group-open:rotate-180"
            fill="none"
            stroke="currentColor"
            viewBox="0 0 24 24"
            aria-hidden="true"
          >
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
          </svg>
        </summary>
        <div className="text-muted-foreground mt-2 space-y-1 font-mono text-xs">
          {allowedChecks.length > 0 ? (
            <>
              {allowedChecks.slice(0, 10).map((checkId) => (
                <span key={checkId} className="block max-w-[200px] truncate">
                  {display(checkId)}
                </span>
              ))}
              {allowedChecks.length > 10 && (
                <span className="text-muted-foreground/70">
                  +{allowedChecks.length - 10} more...
                </span>
              )}
            </>
          ) : (
            <span className="block">(Check IDs available in full catalog)</span>
          )}
        </div>
      </details>
    </div>
  );
}

/**
 * The scan list as a table — one row per scan, linking to its detail view (RF-11). Below the
 * `sm` breakpoint the Mode, Scope and Created columns are hidden (the detail view shows all
 * three), so Target, Status and Findings fit a phone without scrolling sideways.
 */
import Link from "next/link";

import { ModeBadge } from "@/components/mode-badge";
import { SeveritySummary } from "@/components/severity-summary";
import { StatusBadge } from "@/components/status-badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { TERMINAL_STATUSES } from "@/lib/api";
import { absoluteTime, relativeTime } from "@/lib/format";
import type { ScanSummary } from "@/lib/api";
import { display } from "@/lib/text";

const FROM_SM = "hidden sm:table-cell";

export function ScanListTable({ scans }: { scans: ScanSummary[] }) {
  return (
    <Table label="Scans" containerClassName="rounded-md border">
      <TableHeader>
        <TableRow>
          <TableHead>Target</TableHead>
          <TableHead className={FROM_SM}>Mode</TableHead>
          <TableHead className={FROM_SM}>Scope</TableHead>
          <TableHead>Status</TableHead>
          <TableHead>Findings</TableHead>
          <TableHead className={FROM_SM}>Created</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {scans.map((scan) => (
          <TableRow key={scan.id} className="[&_a]:no-underline">
            <TableCell className="font-medium">
              <div className="flex flex-wrap items-center gap-2">
                <Link href={`/scans/${scan.id}`} className="hover:underline">
                  {display(scan.target)}
                </Link>
                {scan.has_warnings ? (
                  <span
                    aria-label="Scan has warnings or check errors"
                    title="Open scan details to review warnings or check errors"
                    className="text-xs font-normal text-amber-700 dark:text-amber-400"
                  >
                    ⚠ Warnings
                  </span>
                ) : null}
                {scan.imported ? (
                  <span className="bg-muted text-muted-foreground rounded px-1.5 py-0.5 text-xs font-normal">
                    Imported report
                  </span>
                ) : null}
              </div>
            </TableCell>
            <TableCell className={FROM_SM}>
              <ModeBadge mode={scan.mode} />
            </TableCell>
            <TableCell className={`${FROM_SM} text-muted-foreground capitalize`}>
              {scan.scope}
            </TableCell>
            <TableCell>
              <StatusBadge status={scan.status} />
            </TableCell>
            <TableCell>
              <SeveritySummary
                counts={scan.counts}
                inProgress={!TERMINAL_STATUSES.has(scan.status as never)}
                emptyLabel={
                  scan.status === "completed"
                    ? "No findings"
                    : TERMINAL_STATUSES.has(scan.status as never)
                      ? "No saved results"
                      : "Scan in progress"
                }
              />
            </TableCell>
            <TableCell
              className={`${FROM_SM} text-muted-foreground`}
              title={absoluteTime(scan.created_at)}
            >
              {relativeTime(scan.created_at)}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

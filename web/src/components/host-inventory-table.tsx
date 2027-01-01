"use client";

import { Badge } from "@/components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { HostInventoryEntry } from "@/lib/api";
import { display } from "@/lib/text";

/** Hosts observed in already-fetched content. Inventory entries never initiate requests. */
export function HostInventoryTable({ items }: { items: HostInventoryEntry[] }) {
  if (items.length === 0) return null;

  const inScopeCount = items.filter((item) => item.in_scope).length;
  return (
    <details className="bg-card/90 rounded-md border p-3" aria-label="Host inventory">
      <summary className="cursor-pointer list-inside font-semibold">
        Discovered hosts ({items.length})
        <span className="text-muted-foreground ml-2 text-sm font-normal">
          {inScopeCount} in scope · {items.length - inScopeCount} out of scope
        </span>
      </summary>
      <div className="mt-3 space-y-3">
        <p className="text-muted-foreground text-sm">
          Hosts are extracted from fetched content only; no separate discovery requests or scans are
          performed.
        </p>
        <Table label="Discovered hosts" containerClassName="rounded-md border">
          <TableHeader>
            <TableRow>
              <TableHead>Host</TableHead>
              <TableHead>Scope</TableHead>
              <TableHead>Discovered via</TableHead>
              <TableHead>Source origins</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((item) => (
              <TableRow key={item.host}>
                <TableCell className="font-mono text-sm">{display(item.host)}</TableCell>
                <TableCell>
                  <Badge variant="outline">{item.in_scope ? "In scope" : "Out of scope"}</Badge>
                </TableCell>
                <TableCell className="text-muted-foreground">
                  {(item.sources ?? []).map((source) => display(source)).join(", ") || "—"}
                </TableCell>
                <TableCell className="max-w-80">
                  <span
                    className="text-muted-foreground block truncate text-xs"
                    title={(item.source_origins ?? []).join("\n")}
                  >
                    {(item.source_origins ?? []).map((origin) => display(origin)).join(", ") || "—"}
                  </span>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </details>
  );
}

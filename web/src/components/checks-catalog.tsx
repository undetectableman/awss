/**
 * The redesigned check catalogue with category grouping, profile badges, and search.
 * Replaces the table-based ChecksTable with a card-based layout grouped by security category.
 */
"use client";

import { useMemo, useState } from "react";

import { CheckOut } from "@/lib/api";
import { severityColor } from "@/lib/severity";
import { display } from "@/lib/text";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";

export function ChecksCatalog({
  checks,
  category,
  mode,
}: {
  checks: CheckOut[];
  category: string;
  mode: string;
}) {
  const [search, setSearch] = useState("");

  const categories = useMemo(() => {
    const unique = new Set(checks.map((c) => c.category));
    return Array.from(unique).sort();
  }, [checks]);

  const filteredChecks = useMemo(() => {
    let out = checks.filter((check) => {
      if (category !== "all" && check.category !== category) return false;
      if (mode !== "all" && check.mode !== mode) return false;
      if (search) {
        const lower = search.toLowerCase();
        return (
          check.name.toLowerCase().includes(lower) ||
          check.id.toLowerCase().includes(lower) ||
          check.category.toLowerCase().includes(lower) ||
          (check as CheckOut & { description?: string }).description?.toLowerCase().includes(lower)
        );
      }
      return true;
    });

    // Sort by severity rank (CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO)
    const severityRank = {
      CRITICAL: 0,
      HIGH: 1,
      MEDIUM: 2,
      LOW: 3,
      INFO: 4,
    };

    out.sort((a, b) => {
      const aRank = severityRank[a.default_severity as keyof typeof severityRank] ?? 99;
      const bRank = severityRank[b.default_severity as keyof typeof severityRank] ?? 99;
      return aRank - bRank;
    });

    return out;
  }, [checks, category, mode, search]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex min-w-0 flex-col items-stretch gap-3 sm:flex-row sm:items-center sm:gap-4">
          <Input
            aria-label="Search checks"
            placeholder="Search checks by ID, name, or description..."
            maxLength={200}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full min-w-0 sm:w-[360px]"
          />
          <Badge variant="secondary" className="text-sm">
            {filteredChecks.length} checks
          </Badge>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {categories
          .filter((cat) => filteredChecks.some((c) => c.category === cat))
          .map((cat) => (
            <div
              key={cat}
              className="group bg-card border-border hover:border-primary/20 min-w-0 rounded-lg border transition-colors"
            >
              <div className="p-5">
                <h2 className="text-lg font-semibold">{display(cat)}</h2>
                <p className="text-muted-foreground mt-1 text-sm">
                  {filteredChecks.filter((c) => c.category === cat).length} checks
                </p>
              </div>

              <div className="space-y-3 p-5">
                {filteredChecks
                  .filter((c) => c.category === cat)
                  .map((check) => (
                    <div
                      key={check.id}
                      className="border-border bg-muted/85 group-hover:bg-muted rounded-md border p-3 transition-colors"
                    >
                      <div className="flex items-center gap-3">
                        <Badge
                          variant="destructive"
                          className="text-xs capitalize"
                          style={{ backgroundColor: severityColor(check.default_severity) }}
                        >
                          {check.default_severity}
                        </Badge>

                        <div className="min-w-0 flex-1">
                          <h3 className="text-sm font-medium">{display(check.name)}</h3>
                          <p className="text-muted-foreground line-clamp-2 text-xs">
                            {display(
                              (check as CheckOut & { description?: string }).description ||
                                check.name,
                            )}
                          </p>
                        </div>

                        <div className="flex items-center gap-1">
                          {check.mode === "passive" && (
                            <Badge variant="outline" className="text-xs">
                              Passive
                            </Badge>
                          )}
                          {check.mode === "active" && (
                            <Badge variant="outline" className="text-xs">
                              Active
                            </Badge>
                          )}
                          {check.mode === "active" && (
                            <Badge variant="secondary" className="text-xs">
                              Authorized
                            </Badge>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
              </div>
            </div>
          ))}

        {filteredChecks.length === 0 && (
          <div className="col-span-full flex items-center justify-center py-12">
            <p className="text-muted-foreground text-center">
              No checks match the current filters.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}

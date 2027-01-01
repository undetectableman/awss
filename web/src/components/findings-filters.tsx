/**
 * The filters above a scan's findings (RF-23): a text search, a minimum severity, a check, and
 * a client-side "Show suppressed" toggle (default on). The first three live in the URL and run on
 * the server; the toggle filters locally so the dashboard can flip it instantly without a request.
 */
"use client";

import { useEffect, useState } from "react";

import { Check } from "lucide-react";
import { FieldSelect } from "@/components/field-select";
import { Input } from "@/components/ui/input";
import { useFindingChecks } from "@/hooks/use-findings";
import { useQueryParams } from "@/hooks/use-query-param";
import { SEVERITY_LABEL, SEVERITY_NAMES } from "@/lib/severity";
import { display } from "@/lib/text";

const ALL = "all";
/** Typing pauses this long before the search reaches the URL, so each keystroke is not a request. */
const SEARCH_DELAY_MS = 300;
/** The API refuses a longer search (`_SEARCH_MAX_LENGTH` in `api/routes/scans.py`). */
const SEARCH_MAX_LENGTH = 200;

/**
 * Search, minimum-severity, check filters and a client-side "Show suppressed" toggle
 * (default on) for one scan's findings.
 *
 * @param scanId - The scan whose checks fill the Check list.
 * @param showSuppressed - Current visibility of suppressed findings.
 * @param onShowSuppressedChange - Called when the user toggles the checkbox.
 */
export function FindingsFilters({
  scanId,
  showSuppressed,
  onShowSuppressedChange,
}: {
  scanId: number;
  showSuppressed: boolean;
  onShowSuppressedChange: (next: boolean) => void;
}) {
  const { search, setParams } = useQueryParams();
  const checks = useFindingChecks(scanId);

  const severity = search.get("severity") ?? ALL;
  const checkId = search.get("check_id") ?? ALL;
  const urlQuery = search.get("q") ?? "";
  const [draft, setDraft] = useState({ urlQuery, text: urlQuery });
  // A changed URL (back/forward or a shared link) wins over the old local draft. This avoids an
  // effect-driven setState while keeping keystrokes local until the debounce commits them.
  const text = draft.urlQuery === urlQuery ? draft.text : urlQuery;

  useEffect(() => {
    const next = text.trim();
    if (next === urlQuery) return;
    const timer = setTimeout(() => setParams({ q: next || null }), SEARCH_DELAY_MS);
    return () => clearTimeout(timer);
  }, [text, urlQuery, setParams]);

  // Only the checks that found something in this scan, so a choice never leads to an empty
  // table. A check id from a shared link that this scan does not have still shows, with 0.
  const counts = checks.data ?? [];
  const checkOptions = counts.map((item) => ({
    value: item.check_id,
    label: `${display(item.check_id)} (${item.count})`,
  }));
  if (checkId !== ALL && !counts.some((item) => item.check_id === checkId)) {
    checkOptions.push({ value: checkId, label: `${display(checkId)} (0)` });
  }

  return (
    <div className="flex flex-wrap items-end gap-3">
      <Input
        type="search"
        aria-label="Search findings"
        placeholder="Search title, URL, parameter"
        maxLength={SEARCH_MAX_LENGTH}
        value={text}
        onChange={(event) => setDraft({ urlQuery, text: event.target.value })}
        className="w-full sm:w-[260px]"
      />
      <FieldSelect
        label="Minimum severity"
        className="w-full sm:w-[180px]"
        value={severity}
        onValueChange={(next) => setParams({ severity: next === ALL ? null : next })}
        options={[
          { value: ALL, label: "Any severity" },
          ...SEVERITY_NAMES.map((name) => ({ value: name, label: SEVERITY_LABEL[name] })),
        ]}
      />
      <FieldSelect
        label="Check"
        className="w-full sm:w-[260px]"
        value={checkId}
        onValueChange={(next) => setParams({ check_id: next === ALL ? null : next })}
        options={[{ value: ALL, label: "All checks" }, ...checkOptions]}
      />
      <label
        className="flex items-center gap-2 text-sm"
        title="Toggle visibility of suppressed findings"
      >
        <input
          type="checkbox"
          checked={showSuppressed}
          onChange={(event) => onShowSuppressedChange(event.target.checked)}
          className="text-severity-medium focus:ring-severity-medium h-4 w-4 rounded border-gray-300"
        />
        <Check className="text-severity-medium size-4" aria-hidden />
        <span>Show suppressed</span>
      </label>
    </div>
  );
}

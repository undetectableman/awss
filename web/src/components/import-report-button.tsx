"use client";

import { useRef, useState, type ChangeEvent } from "react";
import { Upload } from "lucide-react";

import { Button } from "@/components/ui/button";
import { useImportReport } from "@/hooks/use-scans";
import { errorMessage } from "@/lib/api";
import type { ScanResult } from "@/lib/api";

const MAX_REPORT_BYTES = 16 * 1024 * 1024;

/** Selects a canonical AWSS JSON report and stores it in scan history without scanning. */
export function ImportReportButton() {
  const input = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<string | null>(null);
  const mutation = useImportReport();

  async function importFile(event: ChangeEvent<HTMLInputElement>) {
    const control = event.currentTarget;
    const file = control.files?.[0];
    if (!file) return;
    setError(null);

    try {
      if (!file.name.toLowerCase().endsWith(".json")) {
        throw new Error("Choose an AWSS JSON report (.json).");
      }
      if (file.size > MAX_REPORT_BYTES) {
        throw new Error("The report is larger than the 16 MiB import limit.");
      }
      const parsed: unknown = JSON.parse(await file.text());
      await mutation.mutateAsync(parsed as ScanResult);
    } catch (reason) {
      setError(errorMessage(reason, "Could not import this report."));
    } finally {
      control.value = "";
    }
  }

  return (
    <div className="flex flex-col items-start gap-1">
      <input
        ref={input}
        type="file"
        accept=".json,application/json"
        className="sr-only"
        aria-label="Choose AWSS JSON report"
        onChange={importFile}
      />
      <Button
        type="button"
        variant="outline"
        disabled={mutation.isPending}
        onClick={() => input.current?.click()}
      >
        <Upload aria-hidden />
        {mutation.isPending ? "Importing…" : "Import report"}
      </Button>
      {error ? (
        <p role="alert" className="text-destructive max-w-64 text-xs">
          {error}
        </p>
      ) : null}
    </div>
  );
}

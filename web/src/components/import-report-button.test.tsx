import { fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";

import { ImportReportButton } from "@/components/import-report-button";
import { server } from "@/test/msw/server";
import { makeScanOut } from "@/test/fixtures";
import { renderWithClient } from "@/test/render";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
}));

const REPORT = {
  schema_version: 1,
  metadata: {
    target: "https://example.com/",
    mode: "passive",
    scope: "host",
    tool_version: "1.9.1",
    started_at: "2026-12-30T10:00:00Z",
    finished_at: "2026-12-30T10:00:05Z",
    pages_scanned: 1,
    counts: { INFO: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 },
    authenticated: false,
  },
  findings: [],
  technologies: [],
  host_inventory: [],
  errors: [],
  warnings: [],
  pass_failed: false,
};

describe("ImportReportButton", () => {
  it("uploads a canonical JSON report and navigates through the mutation result", async () => {
    const user = userEvent.setup();
    let imported: unknown;
    server.use(
      http.post("*/api/scans/import", async ({ request }) => {
        imported = await request.json();
        return HttpResponse.json(
          makeScanOut({
            id: 44,
            imported: true,
            options: { imported: true, import_source: "json_report" },
          }),
          { status: 201 },
        );
      }),
    );
    renderWithClient(<ImportReportButton />);

    const file = new File([JSON.stringify(REPORT)], "awss-report.json", {
      type: "application/json",
    });
    await user.upload(screen.getByLabelText("Choose AWSS JSON report"), file);

    await waitFor(() => expect(imported).toEqual(REPORT));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("accepts a report larger than the ordinary 1 MiB API body limit", async () => {
    const user = userEvent.setup();
    let imported: unknown;
    server.use(
      http.post("*/api/scans/import", async ({ request }) => {
        imported = await request.json();
        return HttpResponse.json(makeScanOut({ id: 45, imported: true }), { status: 201 });
      }),
    );
    renderWithClient(<ImportReportButton />);

    const padded = `${JSON.stringify(REPORT)}${" ".repeat(1024 * 1024 + 32)}`;
    await user.upload(
      screen.getByLabelText("Choose AWSS JSON report"),
      new File([padded], "large-but-allowed.json", { type: "application/json" }),
    );
    await waitFor(() => expect(imported).toEqual(REPORT));
  });

  it("rejects a non-JSON file before calling the API", async () => {
    let called = false;
    server.use(
      http.post("*/api/scans/import", () => {
        called = true;
        return HttpResponse.json({});
      }),
    );
    renderWithClient(<ImportReportButton />);

    fireEvent.change(screen.getByLabelText("Choose AWSS JSON report"), {
      target: { files: [new File(["not json"], "report.txt", { type: "text/plain" })] },
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("Choose an AWSS JSON report");
    expect(called).toBe(false);
  });

  it("rejects a report larger than the dedicated API import body limit", async () => {
    renderWithClient(<ImportReportButton />);
    const input = screen.getByLabelText("Choose AWSS JSON report");
    fireEvent.change(input, {
      target: {
        files: [
          new File(["x".repeat(16 * 1024 * 1024 + 1)], "large.json", {
            type: "application/json",
          }),
        ],
      },
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "larger than the 16 MiB import limit",
    );
  });
});

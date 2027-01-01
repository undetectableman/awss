import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, delay, http } from "msw";
import { toast } from "sonner";
import { beforeEach, expect, vi } from "vitest";

import { FindingsTable } from "@/components/findings-table";
import { makeFinding } from "@/test/fixtures";
import { server } from "@/test/msw/server";
import { renderWithClient } from "@/test/render";

vi.mock("sonner", () => ({
  toast: {
    success: vi.fn(),
    error: vi.fn(),
  },
}));

describe("FindingsTable", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("clearly labels aggregated occurrence samples and their total count", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({
            fingerprint: "private-ip-aggregated",
            evidence: [
              { label: "body", content: "127.0.0.1 first location" },
              { label: "additional occurrence 2", content: "127.0.0.1 second location" },
              { label: "additional occurrence 3", content: "127.0.0.1 third location" },
              { label: "occurrences", content: "observed 4 times; up to 3 locations are shown" },
            ],
          }),
        ]}
      />,
    );

    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));

    expect(screen.getByText("additional occurrence 2")).toBeInTheDocument();
    expect(screen.getByText("additional occurrence 3")).toBeInTheDocument();
    expect(screen.getByText("Total occurrences")).toBeInTheDocument();
    expect(screen.getByText("observed 4 times; up to 3 locations are shown")).toBeInTheDocument();
    expect(screen.getByText("127.0.0.1 first location")).toBeInTheDocument();
    expect(screen.getByText("127.0.0.1 second location")).toBeInTheDocument();
    expect(screen.getByText("127.0.0.1 third location")).toBeInTheDocument();
  });

  it("explains that severity and confidence are independent", () => {
    renderWithClient(<FindingsTable scanId={7} findings={[]} />);
    expect(
      screen.getByText(
        /Severity describes the potential impact; confidence describes how strongly the evidence supports the finding/,
      ),
    ).toBeInTheDocument();
  });
  it("renders rows in the order given, without re-sorting", () => {
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({ title: "First (low)", severity: "LOW", fingerprint: "a" }),
          makeFinding({ title: "Second (critical)", severity: "CRITICAL", fingerprint: "b" }),
        ]}
      />,
    );
    const titles = screen
      .getAllByRole("row")
      .slice(1)
      .map((row) => row.textContent);
    expect(titles[0]).toContain("First (low)");
    expect(titles[1]).toContain("Second (critical)");
  });

  it("expands a row to show remediation, evidence, CWE and references", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({
            fingerprint: "x",
            remediation: "Add the header.",
            evidence: [{ label: "Raw headers", content: "server: nginx" }],
            cwe: [693],
            references: ["https://example.org/ref"],
          }),
        ]}
      />,
    );
    expect(screen.queryByText("Add the header.")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));

    expect(screen.getByText("Add the header.")).toBeInTheDocument();
    expect(screen.getByText("Raw headers")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "CWE-693" })).toHaveAttribute(
      "href",
      "https://cwe.mitre.org/data/definitions/693.html",
    );
    expect(screen.getByRole("link", { name: "https://example.org/ref" })).toBeInTheDocument();
  });

  it("links an http(s) reference and shows any other scheme as plain text (#161)", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({
            fingerprint: "y",
            references: ["https://example.org/ok", "javascript:alert(1)", "data:text/html,x"],
          }),
        ]}
      />,
    );
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));

    expect(screen.getByRole("link", { name: "https://example.org/ok" })).toHaveAttribute(
      "href",
      "https://example.org/ok",
    );
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
    expect(screen.getByText("data:text/html,x")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "data:text/html,x" })).not.toBeInTheDocument();
  });

  it("shows bidirectional and zero-width characters from the site as escapes", async () => {
    const user = userEvent.setup();
    const rlo = String.fromCodePoint(0x202e);
    const zwsp = String.fromCodePoint(0x200b);
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({
            fingerprint: "z",
            title: `Reflected in ${rlo}fdp.exe`,
            evidence: [{ label: `cookie ad${zwsp}min`, content: `a${rlo}b` }],
          }),
        ]}
      />,
    );
    expect(screen.getByText("Reflected in \\u202efdp.exe")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));

    expect(screen.getByText("cookie ad\\u200bmin")).toBeInTheDocument();
    expect(screen.getByText("a\\u202eb")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(rlo);
    expect(document.body.textContent).not.toContain(zwsp);
  });

  it("escapes them in every field the site can reach, not only the title and the evidence", async () => {
    const user = userEvent.setup();
    const rlo = String.fromCodePoint(0x202e);
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({
            fingerprint: "all",
            description: `desc${rlo}`,
            remediation: `fix${rlo}`,
            location: {
              url: `https://example.com/${rlo}`,
              method: "GET",
              param: `p${rlo}`,
              header: null,
              cookie: null,
            },
            references: [`urn:${rlo}x`],
          }),
          makeFinding({
            fingerprint: "cookie",
            location: {
              url: "https://example.com/",
              method: "GET",
              param: null,
              header: null,
              cookie: `sid${rlo}`,
            },
          }),
        ]}
      />,
    );
    for (const button of screen.getAllByRole("button", { name: /^Expand finding:/ })) {
      await user.click(button);
    }
    expect(screen.getByText("desc\\u202e")).toBeInTheDocument();
    expect(screen.getByText("fix\\u202e")).toBeInTheDocument();
    expect(screen.getByText("urn:\\u202ex")).toBeInTheDocument();
    expect(screen.getAllByText("GET https://example.com/\\u202e · param p\\u202e")).toHaveLength(2);
    expect(screen.getAllByText("GET https://example.com/ · cookie sid\\u202e")).toHaveLength(2);
    expect(document.body.textContent).not.toContain(rlo);
  });

  it("keeps the one-line fields on one line, and lets a description and evidence break", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({
            fingerprint: "nl",
            title: "Title\nforged second line",
            description: "first\nsecond",
            location: {
              url: "https://example.com/a\nb",
              method: "GET",
              param: null,
              header: null,
              cookie: null,
            },
            evidence: [{ label: "Label\nforged", content: "line 1\nline 2" }],
            references: ["urn:a\nb"],
          }),
        ]}
      />,
    );
    expect(screen.getByText("Title\\x0aforged second line")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    expect(screen.getAllByText("GET https://example.com/a\\x0ab")).toHaveLength(2);
    expect(screen.getByText("Label\\x0aforged")).toBeInTheDocument();
    expect(screen.getByText("urn:a\\x0ab")).toBeInTheDocument();
    // a body keeps its line breaks: only the single-line fields escape them
    const description = screen.getByText((_, el) => el?.textContent === "first\nsecond");
    expect(description.tagName).toBe("P");
    expect(screen.getByText((_, el) => el?.textContent === "line 1\nline 2").tagName).toBe("PRE");
  });

  it("opens every outside link in a new tab with no opener and no referrer", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({ fingerprint: "l", cwe: [79], references: ["https://example.org/ref"] }),
        ]}
      />,
    );
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    for (const name of ["CWE-79", "https://example.org/ref"]) {
      const link = screen.getByRole("link", { name });
      expect(link).toHaveAttribute("target", "_blank");
      expect(link).toHaveAttribute("rel", "noreferrer noopener");
    }
  });

  it("collapses an open row on a second click", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <FindingsTable scanId={7} findings={[makeFinding({ title: "One", fingerprint: "x" })]} />,
    );
    await user.click(screen.getByRole("button", { name: "Expand finding: One" }));
    expect(screen.getByText("Remediation.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Collapse finding: One" }));
    expect(screen.queryByText("Remediation.")).not.toBeInTheDocument();
  });

  it("leaves out the CWE and reference blocks when a finding has none", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[makeFinding({ fingerprint: "e", cwe: [], references: [] })]}
      />,
    );
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
    expect(screen.queryByRole("list")).not.toBeInTheDocument();
  });

  it("names each expand button after its finding, so a screen reader can tell them apart", () => {
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({ title: "CSP header is missing", fingerprint: "a" }),
          makeFinding({ title: "Cookie lacks HttpOnly", fingerprint: "b" }),
        ]}
      />,
    );
    const names = screen.getAllByRole("button").map((button) => button.getAttribute("aria-label"));
    expect(names).toEqual([
      "Expand finding: CSP header is missing",
      "Expand finding: Cookie lacks HttpOnly",
    ]);
  });

  it("points aria-controls at the detail row, and only while it exists", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <FindingsTable scanId={7} findings={[makeFinding({ title: "One", fingerprint: "x" })]} />,
    );
    const button = screen.getByRole("button", { name: "Expand finding: One" });
    expect(button).not.toHaveAttribute("aria-controls");

    await user.click(button);

    const opened = screen.getByRole("button", { name: "Collapse finding: One" });
    const detail = document.getElementById(opened.getAttribute("aria-controls") as string);
    expect(detail).toHaveTextContent("Remediation.");
  });

  it("gives the truncated location a tooltip and repeats it in the expanded detail", async () => {
    const user = userEvent.setup();
    const location = {
      url: "https://example.com/a",
      method: "GET",
      param: null,
      header: "Access-Control-Allow-Origin",
      cookie: null,
    };
    renderWithClient(
      <FindingsTable scanId={7} findings={[makeFinding({ fingerprint: "l", location })]} />,
    );
    const full = "GET https://example.com/a · header Access-Control-Allow-Origin";

    expect(screen.getByTitle(full)).toHaveClass("truncate");
    expect(screen.queryByText("Location.")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));

    expect(screen.getByText("Location.")).toBeInTheDocument();
    expect(screen.getAllByText(full)).toHaveLength(2);
  });

  it("scrolls inside a labelled, focusable region reachable by keyboard", () => {
    renderWithClient(<FindingsTable scanId={7} findings={[makeFinding({ fingerprint: "r" })]} />);
    expect(screen.getByRole("region", { name: "Findings" })).toHaveAttribute("tabindex", "0");
  });

  it("renders a suppression badge for a suppressed finding", () => {
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({
            status: "suppressed",
            suppression: {
              id: 1,
              scope: "single",
              reason: "False positive",
              action: "suppress",
              scan_id: 7,
              finding_id: 10,
              fingerprint: null,
              username: "admin",
              created_at: "2026-12-09T10:00:00Z",
            },
          }),
        ]}
      />,
    );
    expect(screen.getByText("Suppressed (Single)")).toBeInTheDocument();
    expect(screen.getByText("False positive")).toBeInTheDocument();
  });

  it("shows unsuppress and suppress actions", async () => {
    const user = userEvent.setup();
    const finding = makeFinding({
      id: 99,
      status: "suppressed",
      suppression: {
        id: 1,
        scope: "single",
        reason: "False positive",
        action: "suppress",
        scan_id: 7,
        finding_id: 99,
        fingerprint: null,
        username: "admin",
        created_at: "2026-12-09T10:00:00Z",
      },
    });

    let posted: any;
    server.use(
      http.post("*/api/scans/7/findings/99/suppression", async ({ request }) => {
        posted = await request.json();
        return HttpResponse.json(
          {
            id: 2,
            action: "unsuppress",
            scope: "single",
            scan_id: 7,
            finding_id: 99,
            fingerprint: null,
            reason: null,
            username: "admin",
            created_at: "2026-12-09T11:00:00Z",
          },
          { status: 201 },
        );
      }),
    );

    renderWithClient(<FindingsTable scanId={7} findings={[finding]} />);
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));

    await user.click(screen.getByRole("button", { name: "Unsuppress" }));
    // Blank input omits the reason field entirely, so the event stores NULL, not "".
    expect(posted).toEqual({ action: "unsuppress" });
  });

  it("confirms and posts global unsuppression for a globally suppressed finding", async () => {
    const user = userEvent.setup();
    const finding = makeFinding({
      id: 99,
      fingerprint: "fp-global",
      status: "suppressed",
      suppression: {
        id: 1,
        scope: "global",
        reason: "Known false positive",
        action: "suppress",
        scan_id: null,
        finding_id: null,
        fingerprint: "fp-global",
        username: "admin",
        created_at: "2026-12-09T10:00:00Z",
      },
    });

    let posted: any;
    let scopeParam: string | null = null;
    server.use(
      http.post("*/api/scans/7/findings/99/suppression", async ({ request }) => {
        posted = await request.json();
        scopeParam = new URL(request.url).searchParams.get("scope");
        return HttpResponse.json(
          {
            id: 2,
            action: "unsuppress",
            scope: "global",
            scan_id: null,
            finding_id: null,
            fingerprint: "fp-global",
            reason: null,
            username: "admin",
            created_at: "2026-12-09T11:00:00Z",
          },
          { status: 201 },
        );
      }),
    );

    renderWithClient(<FindingsTable scanId={7} findings={[finding]} />);
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    await user.click(screen.getByRole("button", { name: "Unsuppress (Global)" }));

    expect(screen.getByText("Unsuppress findings globally?")).toBeInTheDocument();
    expect(scopeParam).toBeNull();

    await user.click(screen.getByRole("button", { name: "Confirm global unsuppression" }));

    await waitFor(() => {
      expect(posted).toEqual({ action: "unsuppress" });
      expect(scopeParam).toBe("global");
      expect(toast.success).toHaveBeenCalledWith("Finding unsuppressed globally.");
    });
  });

  it("can unsuppress one finding without clearing its global suppression for other scans", async () => {
    const user = userEvent.setup();
    const finding = makeFinding({
      id: 99,
      fingerprint: "fp-global",
      status: "suppressed",
      suppression: {
        id: 1,
        scope: "global",
        reason: "Known false positive",
        action: "suppress",
        scan_id: null,
        finding_id: null,
        fingerprint: "fp-global",
        username: "admin",
        created_at: "2026-12-09T10:00:00Z",
      },
    });

    let posted: any;
    let scopeParam: string | null = null;
    server.use(
      http.post("*/api/scans/7/findings/99/suppression", async ({ request }) => {
        posted = await request.json();
        scopeParam = new URL(request.url).searchParams.get("scope");
        return HttpResponse.json(
          {
            id: 2,
            action: "unsuppress",
            scope: "single",
            scan_id: 7,
            finding_id: 99,
            fingerprint: null,
            reason: null,
            username: "admin",
            created_at: "2026-12-09T11:00:00Z",
          },
          { status: 201 },
        );
      }),
    );

    renderWithClient(<FindingsTable scanId={7} findings={[finding]} />);
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    await user.click(screen.getByRole("button", { name: "Unsuppress (Single)" }));

    await waitFor(() => {
      expect(posted).toEqual({ action: "unsuppress" });
      expect(scopeParam).toBe("single");
      expect(toast.success).toHaveBeenCalledWith("Finding unsuppressed.");
    });
  });

  it("posts the typed reason, trimmed, when suppressing", async () => {
    const user = userEvent.setup();
    const finding = makeFinding({
      id: 55,
      status: "open",
      suppression: null,
    });

    let posted: any;
    server.use(
      http.post("*/api/scans/7/findings/55/suppression", async ({ request }) => {
        posted = await request.json();
        return HttpResponse.json(
          {
            id: 1,
            action: "suppress",
            scope: "single",
            scan_id: 7,
            finding_id: 55,
            fingerprint: null,
            reason: "duplicate of known check",
            username: "admin",
            created_at: "2026-12-09T10:00:00Z",
          },
          { status: 201 },
        );
      }),
    );

    renderWithClient(<FindingsTable scanId={7} findings={[finding]} />);
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));

    await user.type(
      screen.getByPlaceholderText("Why is this finding suppressed?"),
      "  duplicate of known check  ",
    );
    await user.click(screen.getByRole("button", { name: "Suppress (Single)" }));

    expect(posted).toEqual({ action: "suppress", reason: "duplicate of known check" });
  });

  it("does NOT render a suppression badge for an open finding", () => {
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({
            status: "open",
            suppression: null,
          }),
        ]}
      />,
    );
    // No badge text for open findings
    expect(screen.queryByText(/^Suppressed/)).not.toBeInTheDocument();
  });

  it("RNF-05: color is not the only signal — badge contains text alongside color", () => {
    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[
          makeFinding({
            status: "suppressed",
            suppression: {
              id: 1,
              scope: "single",
              reason: "False positive",
              action: "suppress",
              scan_id: 7,
              finding_id: 10,
              fingerprint: null,
              username: "admin",
              created_at: "2026-12-09T10:00:00Z",
            },
          }),
        ]}
      />,
    );
    const badge = screen.getByText("Suppressed (Single)");
    expect(badge).toBeInTheDocument();
    // The badge component renders: icon + "Suppressed (Single)" + reason text
    // Both the scope label and the reason are text content, so color is never the only signal
    expect(screen.getByText("False positive")).toBeInTheDocument();
  });

  it("isolates expansion and suppression reason across duplicate fingerprints", async () => {
    const user = userEvent.setup();
    const f1 = makeFinding({
      id: 101,
      title: "Dup Finding A",
      fingerprint: "same-fp",
      status: "open",
      suppression: null,
    });
    const f2 = makeFinding({
      id: 102,
      title: "Dup Finding B",
      fingerprint: "same-fp",
      status: "open",
      suppression: null,
    });

    let postedFindingId: string | undefined;
    let postedBody: any;
    server.use(
      http.post("*/api/scans/7/findings/:findingId/suppression", async ({ params, request }) => {
        postedFindingId = String(params.findingId);
        postedBody = await request.json();
        return HttpResponse.json(
          {
            id: 10,
            action: "suppress",
            scope: "single",
            scan_id: 7,
            finding_id: Number(params.findingId),
            fingerprint: "same-fp",
            reason: postedBody.reason ?? null,
            username: "admin",
            created_at: "2026-12-26T10:00:00Z",
          },
          { status: 201 },
        );
      }),
    );

    renderWithClient(<FindingsTable scanId={7} findings={[f1, f2]} />);

    await user.click(screen.getByRole("button", { name: "Expand finding: Dup Finding A" }));
    expect(screen.getByRole("button", { name: "Collapse finding: Dup Finding A" })).toHaveAttribute(
      "aria-expanded",
      "true",
    );
    expect(screen.getByRole("button", { name: "Expand finding: Dup Finding B" })).toHaveAttribute(
      "aria-expanded",
      "false",
    );

    const inputs = screen.getAllByPlaceholderText("Why is this finding suppressed?");
    expect(inputs).toHaveLength(1);
    await user.type(inputs[0], "reason for A only");

    const singleButtons = screen.getAllByRole("button", { name: "Suppress (Single)" });
    await user.click(singleButtons[0]);

    expect(postedFindingId).toBe("101");
    expect(postedBody).toEqual({ action: "suppress", reason: "reason for A only" });
  });

  it("shows a success toast on single suppression", async () => {
    const user = userEvent.setup();
    server.use(
      http.post("*/api/scans/7/findings/55/suppression", () =>
        HttpResponse.json(
          {
            id: 1,
            action: "suppress",
            scope: "single",
            scan_id: 7,
            finding_id: 55,
            fingerprint: null,
            reason: null,
            username: "admin",
            created_at: "2026-12-26T10:00:00Z",
          },
          { status: 201 },
        ),
      ),
    );

    renderWithClient(
      <FindingsTable scanId={7} findings={[makeFinding({ id: 55, status: "open" })]} />,
    );
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    await user.click(screen.getByRole("button", { name: "Suppress (Single)" }));

    await waitFor(() => {
      expect(toast.success).toHaveBeenCalledWith("Finding suppressed.");
    });
  });

  it("shows an error toast on single suppression failure", async () => {
    const user = userEvent.setup();
    server.use(
      http.post("*/api/scans/7/findings/55/suppression", () =>
        HttpResponse.json({ detail: "scan has no results" }, { status: 409 }),
      ),
    );

    renderWithClient(
      <FindingsTable scanId={7} findings={[makeFinding({ id: 55, status: "open" })]} />,
    );
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    await user.click(screen.getByRole("button", { name: "Suppress (Single)" }));

    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith("scan has no results");
    });
  });

  it("requires confirmation before global suppression and does not mutate before confirming", async () => {
    const user = userEvent.setup();
    let calls = 0;
    let scopeParam: string | null = null;
    server.use(
      http.post("*/api/scans/7/findings/55/suppression", ({ request }) => {
        calls += 1;
        scopeParam = new URL(request.url).searchParams.get("scope");
        return HttpResponse.json(
          {
            id: 2,
            action: "suppress",
            scope: "global",
            scan_id: null,
            finding_id: null,
            fingerprint: "fp-global",
            reason: null,
            username: "admin",
            created_at: "2026-12-26T10:00:00Z",
          },
          { status: 201 },
        );
      }),
    );

    renderWithClient(
      <FindingsTable
        scanId={7}
        findings={[makeFinding({ id: 55, status: "open", fingerprint: "fp-global" })]}
      />,
    );
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    await user.click(screen.getByRole("button", { name: "Suppress (Global)" }));

    expect(screen.getByText(/all findings sharing this fingerprint/i)).toBeInTheDocument();
    expect(calls).toBe(0);

    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(calls).toBe(0);

    await user.click(screen.getByRole("button", { name: "Suppress (Global)" }));
    await user.click(screen.getByRole("button", { name: "Confirm global suppression" }));

    await waitFor(() => {
      expect(calls).toBe(1);
      expect(scopeParam).toBe("global");
      expect(toast.success).toHaveBeenCalledWith("Finding suppressed globally.");
    });
  });

  it("shows an error toast on global suppression failure", async () => {
    const user = userEvent.setup();
    server.use(
      http.post("*/api/scans/7/findings/55/suppression", () =>
        HttpResponse.json({ detail: "forbidden" }, { status: 403 }),
      ),
    );

    renderWithClient(
      <FindingsTable scanId={7} findings={[makeFinding({ id: 55, status: "open" })]} />,
    );
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    await user.click(screen.getByRole("button", { name: "Suppress (Global)" }));
    await user.click(screen.getByRole("button", { name: "Confirm global suppression" }));

    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith("forbidden");
    });
  });

  it("shows success and error toasts for unsuppress", async () => {
    const user = userEvent.setup();
    const finding = makeFinding({
      id: 99,
      status: "suppressed",
      suppression: {
        id: 1,
        scope: "single",
        reason: "False positive",
        action: "suppress",
        scan_id: 7,
        finding_id: 99,
        fingerprint: null,
        username: "admin",
        created_at: "2026-12-09T10:00:00Z",
      },
    });

    server.use(
      http.post("*/api/scans/7/findings/99/suppression", () =>
        HttpResponse.json(
          {
            id: 2,
            action: "unsuppress",
            scope: "single",
            scan_id: 7,
            finding_id: 99,
            fingerprint: null,
            reason: null,
            username: "admin",
            created_at: "2026-12-26T10:00:00Z",
          },
          { status: 201 },
        ),
      ),
    );

    renderWithClient(<FindingsTable scanId={7} findings={[finding]} />);
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));
    await user.click(screen.getByRole("button", { name: "Unsuppress" }));

    await waitFor(() => {
      expect(toast.success).toHaveBeenCalledWith("Finding unsuppressed.");
    });

    server.use(
      http.post("*/api/scans/7/findings/99/suppression", () =>
        HttpResponse.json({ detail: "cannot unsuppress" }, { status: 409 }),
      ),
    );

    await user.click(screen.getByRole("button", { name: "Unsuppress" }));

    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith("cannot unsuppress");
    });
  });

  it("disables suppression actions while a mutation is pending to prevent duplicates", async () => {
    const user = userEvent.setup();
    let calls = 0;
    server.use(
      http.post("*/api/scans/7/findings/55/suppression", async () => {
        calls += 1;
        await delay(150);
        return HttpResponse.json(
          {
            id: 1,
            action: "suppress",
            scope: "single",
            scan_id: 7,
            finding_id: 55,
            fingerprint: null,
            reason: null,
            username: "admin",
            created_at: "2026-12-26T10:00:00Z",
          },
          { status: 201 },
        );
      }),
    );

    renderWithClient(
      <FindingsTable scanId={7} findings={[makeFinding({ id: 55, status: "open" })]} />,
    );
    await user.click(screen.getByRole("button", { name: /^Expand finding:/ }));

    const singleBtn = screen.getByRole("button", { name: "Suppress (Single)" });
    const globalBtn = screen.getByRole("button", { name: "Suppress (Global)" });

    await user.click(singleBtn);

    expect(singleBtn).toBeDisabled();
    expect(globalBtn).toBeDisabled();
    expect(calls).toBe(1);

    await waitFor(() => {
      expect(singleBtn).toBeEnabled();
      expect(globalBtn).toBeEnabled();
    });
  });
});

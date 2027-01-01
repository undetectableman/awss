import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { delay, http, HttpResponse } from "msw";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ScanForm } from "@/components/scan-form";
import { makeCheck } from "@/test/fixtures";
import { server } from "@/test/msw/server";
import { renderWithClient } from "@/test/render";

const { router } = vi.hoisted(() => ({
  router: {
    push: vi.fn(),
    replace: vi.fn(),
    prefetch: vi.fn(),
    refresh: vi.fn(),
    back: vi.fn(),
    forward: vi.fn(),
  },
}));
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/scans/new",
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock("@/components/field-select", () => ({
  FieldSelect: ({ label, value, onValueChange, options, id }: any) => (
    <select
      aria-label={label}
      id={id}
      value={value}
      onChange={(e) => onValueChange(e.target.value)}
    >
      {options.map((o: { value: string; label: string }) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  ),
}));

const defaults = {
  mode: "passive",
  scope: "host",
  max_pages: 25,
  delay_ms: 300,
  follow_robots: true,
  fail_on: "medium",
};

const profilesFetched = vi.fn();

beforeEach(() => {
  profilesFetched.mockClear();
  server.use(
    http.get("*/api/config/defaults", () => HttpResponse.json(defaults)),
    http.get("*/api/checks", () =>
      HttpResponse.json([
        makeCheck({ id: "headers.csp", name: "CSP", mode: "passive" }),
        makeCheck({ id: "tls.version", name: "TLS version", mode: "passive" }),
        makeCheck({ id: "injection.xss.reflected", name: "Reflected XSS", mode: "active" }),
        makeCheck({ id: "injection.xss.stored", name: "Stored XSS", mode: "active" }),
      ]),
    ),
    http.get("*/api/config/profiles", () => {
      profilesFetched();
      return HttpResponse.json([
        {
          id: "passive_only",
          name: "Passive Only",
          description: "API passive profile description.",
          allowed_checks: ["headers.csp", "tls.version"],
          enabled_kinds: [],
          limits: {},
          auth_required_on_active: false,
        },
        {
          id: "safe_active",
          name: "Safe Active",
          description: "API safe active profile description.",
          allowed_checks: ["headers.csp", "tls.version", "injection.xss.reflected"],
          enabled_kinds: [],
          limits: {},
          auth_required_on_active: true,
        },
        {
          id: "advanced_authorized",
          name: "Advanced Authorized",
          description: "API advanced authorized profile description.",
          allowed_checks: [
            "headers.csp",
            "tls.version",
            "injection.xss.reflected",
            "injection.xss.stored",
          ],
          enabled_kinds: [],
          limits: { "injection.xss.reflected": 100, "injection.xss.stored": 50 },
          auth_required_on_active: true,
        },
      ]);
    }),
  );
});

describe("ScanForm", () => {
  it("pre-fills from /api/config/defaults", async () => {
    renderWithClient(<ScanForm />);
    await waitFor(() => expect(screen.getByLabelText("Max pages")).toHaveValue(25));
    expect(screen.getByLabelText("Delay between requests (ms)")).toHaveValue(300);
  });

  it("preserves user edits made before server defaults finish loading", async () => {
    const user = userEvent.setup();
    const defaultsResolved = vi.fn();
    server.use(
      http.get("*/api/config/defaults", async () => {
        await delay(250);
        defaultsResolved();
        return HttpResponse.json(defaults);
      }),
    );

    renderWithClient(<ScanForm />);
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.selectOptions(screen.getByLabelText("Mode"), "active");
    await user.selectOptions(screen.getByLabelText("Scope"), "subdomains");
    await user.clear(screen.getByLabelText("Max pages"));
    await user.type(screen.getByLabelText("Max pages"), "7");

    await waitFor(() => expect(defaultsResolved).toHaveBeenCalledOnce());
    expect(screen.getByLabelText("Target")).toHaveValue("https://example.com");
    expect(screen.getByLabelText("Mode")).toHaveValue("active");
    expect(screen.getByLabelText("Scope")).toHaveValue("subdomains");
    expect(screen.getByLabelText("Max pages")).toHaveValue(7);
    expect(screen.getByLabelText("Authorized by (required)")).toBeInTheDocument();
  });

  it("blocks an active scan with no authorization and shows the warning", async () => {
    const user = userEvent.setup();
    const posted = vi.fn();
    server.use(
      http.post("*/api/scans", () => {
        posted();
        return HttpResponse.json({}, { status: 201 });
      }),
    );

    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.selectOptions(screen.getByLabelText("Mode"), "active");

    expect(screen.getByRole("alert")).toHaveTextContent(/potentially intrusive traffic/i);
    expect(screen.getByRole("note")).toHaveTextContent(/about 300 requests/i);
    expect(screen.getByRole("note")).toHaveTextContent(/delay is applied between requests/i);
    expect(screen.getByRole("alert")).toHaveTextContent(/written scope/i);
    expect(screen.getByRole("alert")).toHaveTextContent(/emergency contact/i);
    expect(
      screen.queryByRole("link", { name: /upstream security guidance/i }),
    ).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(
      await screen.findByText("Active scans require an authorization attestation."),
    ).toBeInTheDocument();
    expect(posted).not.toHaveBeenCalled();
  });

  it("lists the check catalogue in the disabled-checks control", async () => {
    const user = userEvent.setup();
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.click(screen.getByRole("button", { name: /disabled checks/i }));
    expect(await screen.findByRole("checkbox", { name: /headers\.csp/ })).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: /tls\.version/ })).toBeInTheDocument();
  });

  it("maps a server 422 back onto the target field", async () => {
    const user = userEvent.setup();
    server.use(
      http.post("*/api/scans", () =>
        HttpResponse.json(
          { detail: [{ loc: ["body", "target"], msg: "unsupported scheme", type: "value_error" }] },
          { status: 422 },
        ),
      ),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByText("unsupported scheme")).toBeInTheDocument();
  });

  it("submits a valid passive scan and routes to its detail view", async () => {
    const user = userEvent.setup();
    let body: any;
    server.use(
      http.post("*/api/scans", async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ id: 42 }, { status: 201 });
      }),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/42"));
    expect(body).toMatchObject({
      target: "https://example.com",
      mode: "passive",
      scope: "host",
      max_pages: 25,
      profile: "passive_only",
    });
    expect(body).not.toHaveProperty("authorized_by");
  });

  it("sends every field the visitor set, not only the defaults", async () => {
    const user = userEvent.setup();
    let body: unknown;
    server.use(
      http.post("*/api/scans", async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ id: 43 }, { status: 201 });
      }),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    expect(screen.getByText(/each in-scope origin’s own robots\.txt rules/i)).toBeVisible();
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.selectOptions(screen.getByLabelText("Scope"), "subdomains");
    await user.clear(screen.getByLabelText("Max pages"));
    await user.type(screen.getByLabelText("Max pages"), "7");
    await user.clear(screen.getByLabelText("Delay between requests (ms)"));
    await user.type(screen.getByLabelText("Delay between requests (ms)"), "900");
    await user.click(screen.getByRole("checkbox", { name: "Follow robots.txt" }));
    await user.click(screen.getByRole("button", { name: /disabled checks/i }));
    await user.click(await screen.findByRole("checkbox", { name: /tls\.version/ }));
    await user.click(screen.getByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/43"));
    expect(body).toEqual({
      target: "https://example.com",
      mode: "passive",
      scope: "subdomains",
      max_pages: 7,
      delay_ms: 900,
      follow_robots: false,
      disabled_checks: ["tls.version"],
      profile: "passive_only",
      opt_in_checks: [],
    });
  });

  it("sends the attestation with an active scan", async () => {
    const user = userEvent.setup();
    let body: unknown;
    server.use(
      http.post("*/api/scans", async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ id: 44 }, { status: 201 });
      }),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.selectOptions(screen.getByLabelText("Mode"), "active");
    // Select safe_active profile card - wait for it to be enabled after mode change
    const safeActiveCard = await screen.findByRole("button", { name: /safe active/i });
    await user.click(safeActiveCard);
    await user.type(screen.getByLabelText(/authorized by/i), "ticket SEC-12");
    await user.click(screen.getByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/44"));
    expect(body).toMatchObject({
      mode: "active",
      authorized_by: "ticket SEC-12",
      profile: "safe_active",
    });
  });

  it("starts from the server's defaults, active mode and subdomain scope included", async () => {
    server.use(
      http.get("*/api/config/defaults", () =>
        HttpResponse.json({
          ...defaults,
          mode: "active",
          scope: "subdomains",
          follow_robots: false,
          fail_on: "high",
        }),
      ),
    );
    renderWithClient(<ScanForm />);
    await waitFor(() => expect(screen.getByLabelText("Mode")).toHaveValue("active"));
    expect(screen.getByLabelText("Scope")).toHaveValue("subdomains");
    expect(screen.getByRole("checkbox", { name: "Follow robots.txt" })).not.toBeChecked();
    expect(screen.getByLabelText("Authorized by (required)")).toBeInTheDocument();
    expect(screen.getByText("high")).toBeInTheDocument();
  });

  it("shows a generic error when the server refuses without naming a field", async () => {
    const user = userEvent.setup();
    server.use(
      http.post("*/api/scans", () => HttpResponse.json({ detail: "queue full" }, { status: 503 })),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not start the scan.");
  });

  it("shows no generic error when the server's 422 names the field", async () => {
    // the positive control is the test above: same flow, the alert appears
    const user = userEvent.setup();
    server.use(
      http.post("*/api/scans", () =>
        HttpResponse.json(
          { detail: [{ loc: ["body", "target"], msg: "unsupported scheme", type: "value_error" }] },
          { status: 422 },
        ),
      ),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    await screen.findByText("unsupported scheme");
    expect(screen.queryByText(/could not start the scan/i)).not.toBeInTheDocument();
  });

  it("fetches and renders profiles from /api/config/profiles with authoritative check counts", async () => {
    renderWithClient(<ScanForm />);
    expect(await screen.findByText("API safe active profile description.")).toBeInTheDocument();
    expect(profilesFetched).toHaveBeenCalledTimes(1);
    const safeActiveCard = screen.getByRole("button", { name: "Safe Active" });
    expect(safeActiveCard).toHaveTextContent("3checks");
    expect(safeActiveCard).toHaveTextContent("2passive");
    expect(safeActiveCard).toHaveTextContent("1active");
  });

  it("shows stored XSS opt-in only for advanced_authorized + active mode and defaults unchecked", async () => {
    const user = userEvent.setup();
    renderWithClient(<ScanForm />);
    await screen.findByText("API advanced authorized profile description.");

    // Passive mode disables both active profiles and hides stored XSS opt-in.
    expect(screen.queryByRole("checkbox", { name: /stored xss opt-in/i })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /safe active/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /advanced authorized/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /passive only/i })).toBeEnabled();

    // Visible and unchecked when switching to active mode and selecting Advanced Authorized.
    await user.selectOptions(screen.getByLabelText("Mode"), "active");
    expect(screen.getByRole("button", { name: /passive only/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /safe active/i })).toBeEnabled();
    expect(screen.getByRole("button", { name: /advanced authorized/i })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: "Advanced Authorized" }));
    const optIn = await screen.findByRole("checkbox", { name: /stored xss opt-in/i });
    expect(optIn).not.toBeChecked();

    // Resets when switching away to safe_active.
    await user.click(optIn);
    expect(optIn).toBeChecked();
    await user.click(screen.getByRole("button", { name: "Safe Active" }));
    expect(screen.queryByRole("checkbox", { name: /stored xss opt-in/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Advanced Authorized" }));
    expect(await screen.findByRole("checkbox", { name: /stored xss opt-in/i })).not.toBeChecked();
  });

  it("synchronizes profiles across mode transitions and prevents submitting disabled profiles", async () => {
    const user = userEvent.setup();
    let body: any;
    server.use(
      http.post("*/api/scans", async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ id: 77 }, { status: 201 });
      }),
    );
    renderWithClient(<ScanForm />);
    await screen.findByText("API advanced authorized profile description.");

    // Initial Passive mode: Passive Only enabled, both active profiles disabled.
    expect(screen.getByRole("button", { name: /passive only/i })).toBeEnabled();
    expect(screen.getByRole("button", { name: /safe active/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /advanced authorized/i })).toBeDisabled();
    expect(
      screen.getByText(/passive mode only allows passive only\. select active mode/i),
    ).toBeInTheDocument();

    // Clicking disabled active profiles does not enable them or change selection.
    await user.click(screen.getByRole("button", { name: /advanced authorized/i }));
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/77"));
    expect(body).toMatchObject({ mode: "passive", profile: "passive_only" });

    // Switch to Active: Safe Active selected automatically, Passive Only disabled.
    await user.selectOptions(screen.getByLabelText("Mode"), "active");
    expect(screen.getByRole("button", { name: /passive only/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /safe active/i })).toBeEnabled();
    expect(screen.getByRole("button", { name: /advanced authorized/i })).toBeEnabled();

    // Select Advanced Authorized + opt-in, then switch back to Passive: resets to passive_only.
    await user.click(screen.getByRole("button", { name: "Advanced Authorized" }));
    await user.click(await screen.findByRole("checkbox", { name: /stored xss opt-in/i }));
    await user.selectOptions(screen.getByLabelText("Mode"), "passive");
    expect(screen.getByRole("button", { name: /passive only/i })).toBeEnabled();
    expect(screen.getByRole("button", { name: /safe active/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /advanced authorized/i })).toBeDisabled();
    expect(screen.queryByRole("checkbox", { name: /stored xss opt-in/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/77"));
    expect(body).toMatchObject({
      mode: "passive",
      profile: "passive_only",
      opt_in_checks: [],
    });
  });

  it("submits injection.xss.stored in opt_in_checks only when explicitly checked", async () => {
    const user = userEvent.setup();
    let body: unknown;
    server.use(
      http.post("*/api/scans", async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ id: 55 }, { status: 201 });
      }),
    );
    renderWithClient(<ScanForm />);
    await screen.findByText("API advanced authorized profile description.");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.selectOptions(screen.getByLabelText("Mode"), "active");
    await user.click(screen.getByRole("button", { name: "Advanced Authorized" }));
    await user.type(screen.getByLabelText("Authorized by (required)"), "engagement-99");
    await user.click(await screen.findByRole("checkbox", { name: /stored xss opt-in/i }));
    await user.click(screen.getByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/55"));
    expect(body).toMatchObject({
      mode: "active",
      profile: "advanced_authorized",
      authorized_by: "engagement-99",
      opt_in_checks: ["injection.xss.stored"],
    });
  });

  it("shows explicit mode-switch notices and honest unavailable state when profiles fail", async () => {
    const user = userEvent.setup();
    server.use(
      http.get("*/api/config/profiles", () =>
        HttpResponse.json({ detail: "unavailable" }, { status: 503 }),
      ),
    );

    renderWithClient(<ScanForm />);
    expect(
      await screen.findByText(/profile catalog unavailable; showing basic profile options/i),
    ).toBeInTheDocument();
    expect(screen.queryByText("28")).not.toBeInTheDocument();
    expect(screen.queryByText("23")).not.toBeInTheDocument();
    expect(screen.getAllByText("Check counts unavailable")).toHaveLength(3);

    await user.selectOptions(screen.getByLabelText("Mode"), "active");
    expect(
      screen.getByText(/switched to active mode: profile updated to safe active/i),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Authorized by (required)")).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Mode"), "passive");
    expect(
      screen.getByText(/switched to passive mode: profile set to passive only/i),
    ).toBeInTheDocument();
  });

  it("shows a loading status while /api/config/profiles is in flight without hardcoded counts", async () => {
    server.use(
      http.get("*/api/config/profiles", async () => {
        await delay(120);
        return HttpResponse.json([
          {
            id: "passive_only",
            name: "Passive Only",
            description: "API passive profile description.",
            allowed_checks: ["headers.csp"],
            enabled_kinds: [],
            limits: {},
            auth_required_on_active: false,
          },
          {
            id: "safe_active",
            name: "Safe Active",
            description: "API safe active profile description.",
            allowed_checks: ["headers.csp", "injection.xss.reflected"],
            enabled_kinds: [],
            limits: {},
            auth_required_on_active: true,
          },
          {
            id: "advanced_authorized",
            name: "Advanced Authorized",
            description: "API advanced authorized profile description.",
            allowed_checks: ["headers.csp", "injection.xss.reflected"],
            enabled_kinds: [],
            limits: {},
            auth_required_on_active: true,
          },
        ]);
      }),
    );

    renderWithClient(<ScanForm />);
    expect(screen.getByRole("status")).toHaveTextContent(/loading scan profiles/i);
    expect(screen.queryByText("28")).not.toBeInTheDocument();
    expect(screen.queryByText("23")).not.toBeInTheDocument();
    expect(await screen.findByText("API safe active profile description.")).toBeInTheDocument();
  });

  it("preserves advanced_authorized selection without silent downgrade in active mode", async () => {
    const user = userEvent.setup();
    let body: any;
    server.use(
      http.post("*/api/scans", async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ id: 88 }, { status: 201 });
      }),
    );

    renderWithClient(<ScanForm />);
    await screen.findByText("API advanced authorized profile description.");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.selectOptions(screen.getByLabelText("Mode"), "active");

    const advancedCard = screen.getByRole("button", { name: "Advanced Authorized" });
    await user.click(advancedCard);
    expect(advancedCard).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: "Safe Active" })).toHaveAttribute(
      "aria-pressed",
      "false",
    );

    await user.type(screen.getByLabelText("Authorized by (required)"), "audit-42");
    await user.click(screen.getByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/88"));
    expect(body).toMatchObject({
      mode: "active",
      profile: "advanced_authorized",
      authorized_by: "audit-42",
      opt_in_checks: [],
    });
  });
});

import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";

import ChecksPage from "@/app/(app)/checks/page";
import { makeCheck } from "@/test/fixtures";
import { server } from "@/test/msw/server";
import { renderWithClient } from "@/test/render";

vi.mock("@/components/field-select", () => ({
  FieldSelect: ({ label, value, onValueChange, options }: any) => (
    <select aria-label={label} value={value} onChange={(e) => onValueChange(e.target.value)}>
      {options.map((o: { value: string; label: string }) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  ),
}));

const checks = [
  makeCheck({
    id: "headers.csp",
    name: "CSP header",
    category: "HEADERS",
    mode: "passive",
    default_severity: "MEDIUM",
  }),
  makeCheck({
    id: "tls.version",
    name: "TLS config",
    category: "TLS",
    mode: "passive",
    default_severity: "HIGH",
  }),
  makeCheck({
    id: "cors.wildcard",
    name: "CORS policy",
    category: "CORS",
    mode: "active",
    default_severity: "LOW",
  }),
];

describe("ChecksPage", () => {
  it("renders the catalogue and filters by category", async () => {
    const user = userEvent.setup();
    server.use(http.get("*/api/checks", () => HttpResponse.json(checks)));
    renderWithClient(<ChecksPage />);

    await screen.findByText("CSP header");
    expect(screen.getByRole("textbox", { name: "Search checks" })).toBeInTheDocument();
    expect(screen.getAllByText("TLS config")).toHaveLength(1);
    expect(screen.getAllByText("CORS policy")).toHaveLength(1);
    expect(screen.queryByText("No checks registered")).not.toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Filter by category"), "TLS");
    await waitFor(() => {
      expect(screen.getByText("TLS config")).toBeInTheDocument();
    });
    expect(screen.queryByText("CSP header")).not.toBeInTheDocument();
  });

  it("filters by mode", async () => {
    const user = userEvent.setup();
    server.use(http.get("*/api/checks", () => HttpResponse.json(checks)));
    renderWithClient(<ChecksPage />);
    await screen.findByText("CSP header");

    await user.selectOptions(screen.getByLabelText("Filter by mode"), "active");
    await waitFor(() => {
      expect(screen.getByText("CORS policy")).toBeInTheDocument();
    });
    expect(screen.queryByText("CSP header")).not.toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Filter by mode"), "passive");
    await waitFor(() => {
      expect(screen.getByText("TLS config")).toBeInTheDocument();
      expect(screen.getByText("CSP header")).toBeInTheDocument();
    });
    expect(screen.queryByText("CORS policy")).not.toBeInTheDocument();
  });

  it("searches checks by ID, name and description", async () => {
    const user = userEvent.setup();
    server.use(http.get("*/api/checks", () => HttpResponse.json(checks)));
    renderWithClient(<ChecksPage />);
    await screen.findByText("CSP header");

    const search = screen.getByRole("textbox", { name: "Search checks" });
    expect(search).toHaveAttribute("maxLength", "200");
    await user.type(search, "tls.version");
    expect(screen.getByText("TLS config")).toBeInTheDocument();
    expect(screen.queryByText("CSP header")).not.toBeInTheDocument();
    expect(screen.queryByText("CORS policy")).not.toBeInTheDocument();
  });

  it("shows a retry state on failure", async () => {
    server.use(http.get("*/api/checks", () => HttpResponse.error()));
    renderWithClient(<ChecksPage />);
    await screen.findByText(/could not load the check catalogue/i);

    server.use(http.get("*/api/checks", () => HttpResponse.json(checks)));
    await userEvent.setup().click(screen.getByRole("button", { name: "Retry" }));
    await screen.findByText("CSP header");
  });

  it("says so when the API has no checks at all", async () => {
    server.use(http.get("*/api/checks", () => HttpResponse.json([])));
    renderWithClient(<ChecksPage />);
    await screen.findByText(/No checks match the current filters/i);
  });
});

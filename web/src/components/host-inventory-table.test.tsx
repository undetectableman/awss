import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { HostInventoryTable } from "@/components/host-inventory-table";
import { renderWithClient } from "@/test/render";

describe("HostInventoryTable", () => {
  it("keeps the inventory collapsed until requested, then shows hosts and provenance", () => {
    renderWithClient(
      <HostInventoryTable
        items={[
          {
            host: "example.com",
            in_scope: true,
            sources: ["page", "link"],
            source_origins: ["https://example.com/"],
          },
          {
            host: "cdn.example.net",
            in_scope: false,
            sources: ["script"],
            source_origins: ["https://example.com/"],
          },
        ]}
      />,
    );
    const disclosure = screen.getByText(/Discovered hosts \(2\)/);
    expect(disclosure).toBeInTheDocument();
    expect(screen.getByText("example.com")).not.toBeVisible();
    fireEvent.click(disclosure);
    expect(screen.getByText("example.com")).toBeVisible();
    expect(screen.getByText("cdn.example.net")).toBeInTheDocument();
    expect(screen.getByText("In scope")).toBeInTheDocument();
    expect(screen.getByText("Out of scope")).toBeInTheDocument();
    const external = screen.getByText("cdn.example.net").closest("tr") as HTMLElement;
    expect(within(external).getByText("script")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("renders nothing for an empty inventory", () => {
    const { container } = renderWithClient(<HostInventoryTable items={[]} />);
    expect(container).toBeEmptyDOMElement();
  });
});

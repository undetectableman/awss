import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { Logo } from "@/components/logo";

describe("Logo", () => {
  it("renders the official AWSS emblem image unchanged", () => {
    const { getByRole } = render(<Logo className="h-5 w-auto" />);
    const image = getByRole("img", { name: "AWSS cybersecurity shield emblem" });

    expect(image.getAttribute("src")).toContain("/awss-logo.png");
    expect(image).toHaveClass("h-5", "w-auto");
  });
});

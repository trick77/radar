import { render, screen } from "@testing-library/react";

import { HostLinks, hostLinksMax } from "./HostLinks";

test("names the hosts as links, silent and dropped ones faint", () => {
  const { container } = render(
    <HostLinks
      hosts={[
        { name: "db1", version: "1.0", state: "stale" },
        { name: "web 1", version: "1.0", state: "ok" },
        { name: "old1", version: "1.0", state: "dropped" },
      ]}
    />,
  );
  const db1 = screen.getByRole("link", { name: "db1" });
  expect(db1).toHaveAttribute("href", "/h/db1");
  expect(db1).toHaveClass("lnk", "text-faint");
  expect(screen.getByRole("link", { name: "web 1" })).not.toHaveClass(
    "text-faint",
  );
  expect(screen.getByRole("link", { name: "old1" })).toHaveClass("text-faint");
  expect(container).toHaveTextContent(/^db1, web 1, old1$/);
});

test("names up to hostLinksMax hosts, counts the rest", () => {
  const hosts = ["h1", "h2", "h3", "h4", "h5", "h6", "h7"].map((name) => ({
    name,
    version: "1.0",
    state: "ok" as const,
  }));
  const { container } = render(<HostLinks hosts={hosts} />);
  expect(screen.getAllByRole("link")).toHaveLength(hostLinksMax);
  expect(screen.queryByRole("link", { name: "h6" })).toBeNull();
  expect(container).toHaveTextContent(/^h1, h2, h3, h4, h5 \+2 more$/);
});

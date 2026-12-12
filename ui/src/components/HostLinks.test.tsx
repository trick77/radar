import { render, screen } from "@testing-library/react";

import { HostLinks } from "./HostLinks";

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

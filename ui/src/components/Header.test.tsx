import { render, screen } from "@testing-library/react";

import { overview } from "../test/fixtures";
import { Header } from "./Header";

test("no word on the sources while all answer", () => {
  render(<Header route={{ name: "overview" }} overview={overview()} />);
  expect(screen.queryByText(/failing/)).toBeNull();
});

test("nav, source health and a sign-out form that posts", () => {
  const o = overview();
  o.sources.push({
    source: "nvd",
    lastOk: null,
    lastErr: null,
    error: "x",
    healthy: false,
  });
  render(
    <Header route={{ name: "host", id: "web1" }} overview={o} name="Jan" />,
  );
  expect(screen.getByRole("link", { name: "Hosts" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  expect(screen.getByText("1 of 2 sources failing")).toHaveClass("warn-t");
  // The last answer of a source, not when the response was built.
  expect(screen.getByText(/^Checked/)).toHaveTextContent("Checked 1 h ago");
  expect(screen.getByText("Jan")).toBeInTheDocument();
  const form = screen.getByRole("button", { name: "Sign out" }).closest("form");
  expect(form).toHaveAttribute("method", "post");
  expect(form).toHaveAttribute("action", "/logout");
});

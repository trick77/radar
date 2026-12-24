import { render, screen, within } from "@testing-library/react";

import type { Route } from "../router";
import { overview } from "../test/fixtures";
import { Header } from "./Header";

test.each<[Route, string | undefined]>([
  [{ name: "overview" }, "Overview"],
  [{ name: "findings", query: new URLSearchParams() }, "Findings"],
  [{ name: "software" }, "Software"],
  [{ name: "product", id: "php" }, "Software"],
  [{ name: "network" }, "Network"],
  [{ name: "address", subject: "203.0.113.128/25" }, "Network"],
  [{ name: "hosts" }, "Hosts"],
  [{ name: "host", id: "web1" }, "Hosts"],
  [{ name: "vuln", id: "CVE-2026-1" }, undefined],
])("the nav marks where %o belongs", (route, label) => {
  render(<Header route={route} overview={undefined} />);
  const links = within(screen.getByRole("navigation")).getAllByRole("link");
  expect(links.map((a) => [a.textContent, a.getAttribute("href")])).toEqual([
    ["Overview", "/"],
    ["Findings", "/findings"],
    ["Software", "/software"],
    ["Network", "/network"],
    ["Hosts", "/hosts"],
  ]);
  const current = links.filter((a) => a.hasAttribute("aria-current"));
  expect(current.map((a) => a.textContent)).toEqual(label ? [label] : []);
});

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

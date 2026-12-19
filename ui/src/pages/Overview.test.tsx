import { fireEvent, render, screen, within } from "@testing-library/react";

import type { Overview } from "../api/types";
import type { ApiState } from "../data";
import {
  bazarr,
  overview,
  ownImage,
  product,
  running,
  scanNpmError,
  scanSbomMissing,
} from "../test/fixtures";
import { clip, OverviewPage } from "./Overview";

function state(over: Partial<ApiState<Overview>> = {}): ApiState<Overview> {
  return {
    data: overview(),
    error: undefined,
    loading: false,
    reload: vi.fn(),
    ...over,
  };
}

const rowOf = (name: string) =>
  screen.getAllByRole("link", { name })[0].closest("tr")!;

afterEach(() => {
  window.history.replaceState(null, "", "/");
});

test("tiles link to the filtered findings", () => {
  render(<OverviewPage state={state()} />);
  const tile = screen.getByRole("link", { name: /Patch now\s*1/ });
  expect(tile).toHaveAttribute("href", "/findings?level=now");
  expect(tile).toHaveTextContent("across 1 product");
  expect(document.title).toBe("Radar");
});

test("product row: versions, support, counts, most urgent finding", () => {
  render(<OverviewPage state={state()} />);
  const r = within(rowOf("PHP"));
  expect(r.getByText("8.3.30")).toBeInTheDocument();
  expect(r.getByText("supported until 31.12.2027")).toBeInTheDocument();
  expect(r.getByText("update available")).toBeInTheDocument();
  expect(r.getByText("Patch now")).toBeInTheDocument();
  expect(
    r.getByRole("link", { name: "Memory corruption in stream filters" }),
  ).toHaveAttribute("href", "/v/CVE-2026-1");

  fireEvent.click(r.getByText("runtime"));
  expect(window.location.pathname).toBe("/p/php");
});

test("a fix only in a prerelease says no fix yet, counted on its own", () => {
  const o = overview({
    counts: { now: 1, soon: 2, nofix: 1, watch: 2 },
    products: [product(), bazarr()],
  });
  render(<OverviewPage state={state({ data: o })} />);
  const tr = rowOf("Bazarr");
  expect(within(tr).getByText("No fix yet")).toHaveClass("do", "do-nofix");
  expect(tr.querySelector(".rest")).toHaveTextContent(
    /^1 finding · 2 to watch$/,
  );
  expect(within(tr).queryByText("Patch now")).toBeNull();
  const tile = screen.getByRole("link", { name: /No fix yet\s*1/ });
  expect(tile).toHaveAttribute("href", "/findings?level=nofix");
});

test("findings by urgency, then updates, then idle by name", () => {
  const current = [running({ behind: false })];
  const products = [
    product({ id: "zz", name: "Zed", level: "clear", running: current }),
    product({ id: "w", name: "Watcher", level: "watch" }),
    product({ id: "up1", name: "Upper", level: "clear" }),
    product({ id: "litellm", name: "LiteLLM", level: "soon" }),
    product({ id: "f", name: "Fresh", level: "clear", baselined: false }),
    bazarr(),
    product({ id: "java", name: "Java", level: "now" }),
    product({ id: "aa", name: "Ace", level: "clear", running: current }),
    // A latest with known vulnerabilities is no update: the row stays idle.
    product({
      id: "risky",
      name: "Risky",
      level: "clear",
      latestCheck: { affected: 2, unknown: 0, complete: true },
    }),
  ];
  render(<OverviewPage state={state({ data: overview({ products }) })} />);
  const names = [...document.querySelectorAll("tbody tr .prod a")].map(
    (a) => a.textContent,
  );
  // A first scan with nothing found yet keeps its watchlist slot.
  expect(names).toEqual([
    "Java",
    "LiteLLM",
    "Fresh",
    "Bazarr",
    "Watcher",
    "Upper",
    "Ace",
    "Risky",
    "Zed",
  ]);
  expect(within(rowOf("Upper")).getByText("Update")).toHaveClass("do-update");
  expect(rowOf("Upper")).not.toHaveClass("idle");
  expect(rowOf("Ace")).toHaveClass("idle");
  expect(rowOf("Risky")).toHaveClass("idle");
  expect(within(rowOf("Risky")).queryByText("Update")).toBeNull();
  // Radar cannot know there is nothing to do before the first scan.
  expect(rowOf("Fresh")).not.toHaveClass("idle");
  expect(within(rowOf("Fresh")).getByText("First scan running")).toBeVisible();
});

test("an own image not fully read is marked and never idle", () => {
  const clear = {
    level: "clear" as const,
    newest: null,
    counts: { now: 0, soon: 0, nofix: 0, watch: 0 },
  };
  const products = [
    ownImage({ id: "partial", name: "partial", scan: scanNpmError, ...clear }),
    ownImage({ id: "found", name: "found", scan: scanSbomMissing }),
    ownImage({ id: "done", name: "done", ...clear }),
    product({
      id: "aa",
      name: "Ace",
      ...clear,
      running: [running({ behind: false })],
    }),
  ];
  render(<OverviewPage state={state({ data: overview({ products }) })} />);

  const partial = rowOf("partial");
  expect(partial).not.toHaveClass("idle");
  const mark = within(partial).getByText("scan incomplete");
  expect(mark).toHaveClass("warn-t");
  expect(mark).toHaveAttribute(
    "title",
    "npm unknown: package-lock.json: 404 Not Found",
  );
  expect(mark).toHaveTextContent(
    "scan incomplete: npm unknown: package-lock.json: 404 Not Found",
  );
  expect(within(partial).queryByText("Nothing to do")).toBeNull();

  // Findings found so far keep their badge, with the mark.
  const found = rowOf("found");
  expect(within(found).getByText("Patch now")).toHaveClass("do-now");
  expect(within(found).getByText("scan incomplete")).toHaveAttribute(
    "title",
    "Contents unknown: no SBOM attestation in the image",
  );

  // A complete own image and a watchlist product idle as before.
  expect(rowOf("done")).toHaveClass("idle");
  expect(within(rowOf("done")).queryByText("scan incomplete")).toBeNull();
  expect(rowOf("Ace")).toHaveClass("idle");
  expect(within(rowOf("Ace")).queryByText("scan incomplete")).toBeNull();
});

test("activity, sources and trend", () => {
  const o = overview();
  o.activity.push({
    at: o.generatedAt,
    kind: "release",
    productId: "php",
    vulnId: "",
    text: "8.3.37 released",
  });
  o.sources.push({
    source: "nvd",
    lastOk: o.generatedAt,
    lastErr: o.generatedAt,
    error: "rate limited",
    healthy: false,
  });
  render(<OverviewPage state={state({ data: o })} />);
  expect(screen.getByText("CVE-2026-1 affects php 8.3.30")).toBeInTheDocument();
  fireEvent.click(screen.getByText("8.3.37 released"));
  expect(window.location.pathname).toBe("/p/php");
  expect(screen.getByText("rate limited")).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "failing" })).toBeInTheDocument();
  expect(screen.getByText("History builds up from today")).toBeInTheDocument();
});

test("loading shows skeletons; errors keep the data", () => {
  const reload = vi.fn();
  const { container, rerender } = render(
    <OverviewPage state={state({ data: undefined, loading: true })} />,
  );
  expect(container.querySelectorAll(".skeleton").length).toBeGreaterThan(0);

  rerender(
    <OverviewPage state={state({ error: new Error("offline"), reload })} />,
  );
  expect(screen.getByRole("alert")).toHaveTextContent("offline");
  expect(screen.getAllByRole("link", { name: "PHP" }).length).toBeGreaterThan(
    0,
  );
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(reload).toHaveBeenCalled();
});

test("clip shortens long summaries at a word", () => {
  expect(clip("short summary \n")).toBe("short summary");
  const c = clip("word ".repeat(40));
  expect(c.length).toBeLessThanOrEqual(111);
  expect(c.endsWith("word…")).toBe(true);
  expect(clip("x".repeat(200), 10)).toBe("x".repeat(10) + "…");
});

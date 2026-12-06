import { fireEvent, render, screen, within } from "@testing-library/react";

import type { Overview } from "../api/types";
import { actionHint } from "../components/LevelBadge";
import type { ApiState } from "../data";
import { bazarr, overview, product, running } from "../test/fixtures";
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

function cellOf(tr: HTMLElement, label: string): HTMLElement {
  return tr.querySelector<HTMLElement>(`td[data-label="${label}"]`)!;
}

// An empty cell has no text and is marked so phone cards can hide it.
function expectEmptyCell(tr: HTMLElement, label: string) {
  const cell = cellOf(tr, label);
  expect(cell).toHaveClass("cell-empty");
  expect(cell).toHaveTextContent(/^$/);
}

// An idle row's Action cell shows nothing: no badge, no dash, only the
// action spelled out for screen readers; phone cards hide the cell from sight
// only, so it is still read out.
function expectIdleAction(tr: HTMLElement) {
  const cell = cellOf(tr, "Action");
  expect(cell).toHaveClass("cell-sr");
  expect(cell).not.toHaveClass("cell-empty");
  expect(cell).toHaveTextContent(/^Nothing to do$/);
  expect(within(cell).getByText("Nothing to do")).toHaveClass("sr-only");
  expect(cell.querySelector(".do")).toBeNull();
}

afterEach(() => {
  window.history.replaceState(null, "", "/");
});

test("tiles link to the filtered findings", () => {
  render(<OverviewPage state={state()} />);
  const tile = screen.getByRole("link", { name: /Patch now\s*1/ });
  expect(tile).toHaveAttribute("href", "/findings?level=now");
  expect(tile).toHaveTextContent("across 1 product");
  expect(screen.getByRole("link", { name: /Watch\s*0/ })).toHaveTextContent(
    "none open",
  );
  expect(document.title).toBe("Radar");
});

test("product row: versions, support, counts, most urgent finding", () => {
  render(<OverviewPage state={state()} />);
  // The column shows the most urgent open finding, not the newest.
  expect(
    screen.getByRole("columnheader", { name: "Most urgent finding" }),
  ).toBeInTheDocument();
  expect(screen.queryByText(/Newest finding/i)).toBeNull();
  const row = screen.getAllByRole("link", { name: "PHP" })[0].closest("tr")!;
  const r = within(row);
  expect(
    r
      .getByRole("link", { name: "Memory corruption in stream filters" })
      .closest("td"),
  ).toHaveAttribute("data-label", "Most urgent finding");
  expect(r.getByText("8.3.30")).toBeInTheDocument();
  expect(r.getByText("supported until 31.12.2027")).toBeInTheDocument();
  expect(r.getByText("update available")).toBeInTheDocument();
  expect(r.getByText("Patch now")).toBeInTheDocument();
  // A row with something to do keeps both cells, on a phone too.
  expect(cellOf(row, "Action")).not.toHaveClass("cell-empty");
  expect(cellOf(row, "Most urgent finding")).not.toHaveClass("cell-empty");
  expect(
    r.getByRole("link", { name: "Memory corruption in stream filters" }),
  ).toHaveAttribute("href", "/v/CVE-2026-1");

  fireEvent.click(r.getByText("runtime"));
  expect(window.location.pathname).toBe("/p/php");

  window.history.replaceState(null, "", "/");
  fireEvent.click(r.getByRole("link", { name: /Memory corruption/ }));
  expect(window.location.pathname).toBe("/v/CVE-2026-1");
});

test("latest names its known vulnerabilities, only when there are", () => {
  const o = overview({
    products: [
      product({
        id: "boot",
        name: "Spring Boot",
        checkScope: "self",
        latestCheck: { affected: 2, unknown: 1, complete: true },
      }),
      product({
        id: "php",
        latestCheck: { affected: 0, unknown: 0, complete: true },
      }),
      product({ id: "node", name: "Node", latestCheck: null }),
    ],
  });
  render(<OverviewPage state={state({ data: o })} />);
  const row = (name: string) =>
    within(screen.getAllByRole("link", { name })[0].closest("tr")!);
  // The line wraps only between its parts.
  const part = row("Spring Boot").getByText("2 known vulnerabilities so far");
  expect(part).toHaveClass("kv-part");
  expect(row("Spring Boot").getByText("1 unverified")).toHaveClass("kv-part");
  expect(part.closest(".l2")).toHaveClass("warn-t");
  expect(part.closest(".l2")).toHaveTextContent(
    "2 known vulnerabilities so far · 1 unverified",
  );
  expect(row("PHP").queryByText(/known vulnerabilit/)).toBeNull();
  expect(row("Node").queryByText(/known vulnerabilit/)).toBeNull();
});

test("support wording, unbaselined and empty products", () => {
  const o = overview({
    products: [
      product({
        id: "boot",
        name: "Spring Boot",
        kind: "maven-boot",
        running: [
          running({ support: "eol", eol: "2025-12-31T00:00:00Z" }),
          running({
            version: "3.5.0",
            support: "ending",
            eol: "2027-01-31T00:00:00Z",
          }),
          running({ version: "3.6.0", support: "unknown", behind: false }),
        ],
        baselined: false,
        newest: null,
      }),
      product({
        id: "wp",
        name: "WordPress",
        running: [running({ behind: false, eol: null })],
        level: "clear",
      }),
      product({ id: "x", name: "X", running: [], latest: "" }),
    ],
  });
  render(<OverviewPage state={state({ data: o })} />);
  expect(screen.getByText("end of life since 31.12.2025")).toBeInTheDocument();
  expect(screen.getByText("ends 31.01.2027")).toBeInTheDocument();
  // An unbaselined product with findings keeps its level, says the scan is
  // not done yet, and shows the counts found so far.
  const boot = within(
    screen.getAllByRole("link", { name: "Spring Boot" })[0].closest("tr")!,
  );
  expect(boot.getByText("Patch now")).toHaveClass("do-now");
  expect(boot.getByText("First scan running")).toHaveClass("l2");
  expect(screen.getAllByText("First scan running")).toHaveLength(1);
  expect(boot.getByText("2 soon").closest(".rest")).toHaveClass("l2");
  // No most urgent finding yet: the cell stays empty.
  expectEmptyCell(
    screen.getAllByRole("link", { name: "Spring Boot" })[0].closest("tr")!,
    "Most urgent finding",
  );
  // Running the latest gets no line of its own.
  expect(screen.queryByText("up to date")).toBeNull();
  const wp = within(
    screen.getAllByRole("link", { name: "WordPress" })[0].closest("tr")!,
  );
  expect(
    wp.getByText("8.6.0", { selector: ".ver" }).closest("td"),
  ).toHaveTextContent(/^8\.6\.0$/);
  expectIdleAction(
    screen.getAllByRole("link", { name: "WordPress" })[0].closest("tr")!,
  );
});

test("a fix only in a prerelease says no fix yet, counted on its own", () => {
  const o = overview({
    counts: { now: 1, soon: 2, nofix: 1, watch: 2 },
    products: [product(), bazarr()],
  });
  render(<OverviewPage state={state({ data: o })} />);
  const heads = screen.getAllByRole("columnheader");
  expect(heads.map((h) => h.textContent)).toEqual([
    "Product",
    "Running",
    "Latest",
    "Action",
    "Most urgent finding",
  ]);
  expect(
    screen.getByRole("columnheader", { name: "Action" }).getAttribute("title"),
  ).toContain("No fix yet:");
  expect(screen.getByRole("columnheader", { name: "Action" })).toHaveClass(
    "th-help",
  );

  const tr = screen.getAllByRole("link", { name: "Bazarr" })[0].closest("tr")!;
  const r = within(tr);
  const badge = r.getByText("No fix yet");
  expect(badge).toHaveClass("do", "do-nofix");
  expect(badge).toHaveTextContent(/^No fix yet$/);
  expect(badge).toHaveAttribute("title", actionHint.nofix);
  expect(tr.querySelector(".rest")).toHaveTextContent(
    /^1 finding · 2 to watch$/,
  );
  // Its own count keeps the no fix colour, like a no fix count beside another
  // action.
  expect(r.getByText("1 finding")).toHaveClass("rest-nofix");
  expect(r.queryByText("Patch now")).toBeNull();
  expect(r.queryByText("up to date")).toBeNull();
  expect(r.queryByText("update available")).toBeNull();
  expect(tr.querySelectorAll("td.num")).toHaveLength(0);

  // Its own tile, filtering the findings by action.
  const tile = screen.getByRole("link", { name: /No fix yet\s*1/ });
  expect(tile).toHaveClass("tile-nofix");
  expect(tile).toHaveAttribute("href", "/findings?level=nofix");
  expect(tile).toHaveTextContent("across 1 product");
});

test("only a baselined clear product row is idle", () => {
  const o = overview({
    products: [
      product({
        id: "wp",
        name: "WordPress",
        level: "clear",
        running: [running({ behind: false })],
      }),
      product({ id: "go", name: "Go", level: "watch" }),
      product({ id: "new", name: "Fresh", level: "clear", baselined: false }),
      product({ id: "nb", name: "Nginx", level: "soon", baselined: false }),
    ],
  });
  render(<OverviewPage state={state({ data: o })} />);
  const row = (name: string) =>
    within(screen.getAllByRole("link", { name })[0].closest("tr")!);
  const tr = (name: string) =>
    screen.getAllByRole("link", { name })[0].closest("tr")!;
  expect(tr("WordPress")).toHaveClass("idle");
  expect(tr("WordPress")).not.toHaveClass("quiet");
  expectIdleAction(tr("WordPress"));
  expect(row("WordPress").queryByText("First scan running")).toBeNull();
  expect(tr("Go")).not.toHaveClass("idle");
  expect(tr("Fresh")).not.toHaveClass("idle");
  // Radar cannot know there is nothing to do before the first scan; the
  // row says so once, in its Action cell.
  expect(row("Fresh").getAllByText("First scan running")).toHaveLength(1);
  expect(row("Fresh").getByText("First scan running")).toHaveClass(
    "text-muted",
  );
  expect(cellOf(tr("Fresh"), "Action")).not.toHaveClass("cell-empty");
  expect(cellOf(tr("Fresh"), "Action")).not.toHaveClass("cell-sr");
  expect(row("Fresh").queryByText("Nothing to do")).toBeNull();
  // Its zeros are not known yet: no count, no rest line.
  expect(tr("Fresh").querySelector(".rest")).toBeNull();
  // Findings in the first scan: badge, the note, the counts so far.
  expect(tr("Nginx")).not.toHaveClass("idle");
  expect(row("Nginx").getByText("Patch soon")).toHaveClass("do-soon");
  expect(row("Nginx").getAllByText("First scan running")).toHaveLength(1);
  expect(row("Nginx").getByText("First scan running")).toHaveClass("l2");
  expect(tr("Nginx").querySelector(".rest")).toHaveTextContent(
    /^2 findings · 1 now$/,
  );
});

test("the line under the action badge names its count, then the rest", () => {
  const o = overview({
    products: [
      product({
        id: "php",
        level: "now",
        baselined: true,
        counts: { now: 3, soon: 5, nofix: 0, watch: 43 },
      }),
      product({
        id: "nginx",
        name: "Nginx",
        level: "soon",
        counts: { now: 0, soon: 1, nofix: 2, watch: 0 },
      }),
    ],
  });
  render(<OverviewPage state={state({ data: o })} />);
  const tr = screen.getAllByRole("link", { name: "PHP" })[0].closest("tr")!;
  const badge = within(tr).getByText("Patch now");
  expect(badge).toHaveClass("do", "do-now");
  expect(badge).toHaveTextContent(/^Patch now$/);
  expect(badge).toHaveAttribute("title", actionHint.now);
  const rest = tr.querySelector(".rest")!;
  expect(rest).toHaveClass("l2");
  expect(rest).toHaveTextContent(/^3 findings · 5 soon · 43 to watch$/);
  const own = within(rest as HTMLElement).getByText("3 findings");
  expect(own).toHaveClass("whitespace-nowrap");
  expect(own).not.toHaveClass("text-faint");
  // Each count stays on one line; the line wraps only between them.
  const soon = within(rest as HTMLElement).getByText("5 soon");
  expect(soon).toHaveClass("whitespace-nowrap");
  expect(soon).not.toHaveClass("text-faint");
  expect(within(rest as HTMLElement).getByText("43 to watch")).toHaveClass(
    "whitespace-nowrap",
    "text-faint",
  );

  // No fix yet keeps its urgency colour in the line.
  const nginx = screen
    .getAllByRole("link", { name: "Nginx" })[0]
    .closest("tr")!;
  expect(within(nginx).getByText("Patch soon")).toHaveAttribute(
    "title",
    actionHint.soon,
  );
  expect(nginx.querySelector(".rest")).toHaveTextContent(
    /^1 finding · 2 no fix$/,
  );
  expect(within(nginx).getByText("2 no fix")).toHaveClass(
    "whitespace-nowrap",
    "rest-nofix",
  );
});

test("idle products come last, by name; the rest keep API order", () => {
  const current = [running({ behind: false })];
  const products = [
    product({ id: "z", name: "Zeta", level: "clear", running: current }),
    product({ id: "php", name: "PHP", level: "now" }),
    product({ id: "a", name: "Alpha", level: "clear", running: current }),
    product({ id: "f", name: "Fresh", level: "clear", baselined: false }),
  ];
  const o = overview({ products, activity: [] });
  render(<OverviewPage state={state({ data: o })} />);
  const names = [...document.querySelectorAll("tbody tr .prod a")].map(
    (a) => a.textContent,
  );
  expect(names).toEqual(["PHP", "Fresh", "Alpha", "Zeta"]);
  expect(o.products.map((p) => p.name)).toEqual([
    "Zeta",
    "PHP",
    "Alpha",
    "Fresh",
  ]);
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
    product({ id: "s2", name: "Second soon", level: "soon" }),
    product({ id: "up0", name: "Another update", level: "clear" }),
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
    "Second soon",
    "Bazarr",
    "Watcher",
    "Upper",
    "Another update",
    "Ace",
    "Zed",
  ]);
  const tr = (name: string) =>
    screen.getAllByRole("link", { name })[0].closest("tr")!;
  expect(within(tr("Upper")).getByText("Update")).toHaveClass(
    "do",
    "do-update",
  );
  expect(cellOf(tr("Upper"), "Action")).not.toHaveClass("cell-empty");
  expect(
    cellOf(tr("Upper"), "Action").querySelector(".do-update"),
  ).not.toBeNull();
  expect(tr("Upper")).not.toHaveClass("idle");
  expectIdleAction(tr("Ace"));
  expect(tr("Ace")).toHaveClass("idle");
  expect(tr("Zed")).toHaveClass("idle");
  // Update is no counter column.
  expect(
    screen.queryByRole("columnheader", { name: "Update" }),
  ).not.toBeInTheDocument();
});

test("a latest with known vulnerabilities is no update; the row stays idle", () => {
  const products = [
    product({
      id: "risky",
      name: "Risky",
      level: "clear",
      latestCheck: { affected: 2, unknown: 0, complete: true },
    }),
    product({ id: "java", name: "Java", level: "now" }),
  ];
  render(<OverviewPage state={state({ data: overview({ products }) })} />);
  const tr = screen.getAllByRole("link", { name: "Risky" })[0].closest("tr")!;
  expect(tr).toHaveClass("idle");
  expectIdleAction(tr);
  expect(within(tr).queryByText("Update")).toBeNull();
  // The Latest cell still says why.
  expect(within(tr).getByText("update available")).toBeInTheDocument();
  expect(
    within(tr).getByText("2 known vulnerabilities").closest(".l2"),
  ).toHaveClass("warn-t");
  const names = [...document.querySelectorAll("tbody tr .prod a")].map(
    (a) => a.textContent,
  );
  expect(names).toEqual(["Java", "Risky"]);
});

test("activity, sources and trend", () => {
  const o = overview();
  o.activity.push(
    {
      at: o.generatedAt,
      kind: "release",
      productId: "php",
      vulnId: "",
      text: "8.3.37 released",
    },
    {
      at: o.generatedAt,
      kind: "source-error",
      productId: "",
      vulnId: "",
      text: "nvd failed",
    },
  );
  o.sources.push({
    source: "nvd",
    lastOk: o.generatedAt,
    lastErr: o.generatedAt,
    error: "rate limited",
    healthy: false,
  });
  render(<OverviewPage state={state({ data: o })} />);
  const items = screen.getAllByRole("listitem");
  expect(items[items.length - 1]).toHaveTextContent("affects php");
  expect(screen.getByText("new")).toBeInTheDocument();
  expect(screen.getByText("source")).toBeInTheDocument();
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
  expect(screen.getAllByRole("link", { name: "PHP" })).toHaveLength(2);
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(reload).toHaveBeenCalled();
});

test("empty lists", () => {
  render(
    <OverviewPage
      state={state({
        data: overview({ products: [], activity: [], sources: [] }),
      })}
    />,
  );
  expect(screen.getByText("No products on the watchlist.")).toBeInTheDocument();
  expect(screen.getByText("Nothing happened yet.")).toBeInTheDocument();
  expect(screen.getByText("No source polled yet.")).toBeInTheDocument();
});

test("clip shortens long summaries at a word", () => {
  expect(clip("short")).toBe("short");
  const long = "word ".repeat(40);
  const c = clip(long);
  expect(c.length).toBeLessThanOrEqual(111);
  expect(c.endsWith("word…")).toBe(true);
  expect(clip("x".repeat(200), 10)).toBe("x".repeat(10) + "…");
});

test("clip drops trailing whitespace", () => {
  expect(clip("short summary \n")).toBe("short summary");
  expect(clip("abc " + " ".repeat(20), 10)).toBe("abc");
});

import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { setRunning } from "../api/client";
import type { Overview, ProductDetail, ProductRow } from "../api/types";
import type { ApiState } from "../data";
import { sep } from "../router";
import {
  bazarr,
  hoursAgo,
  overview,
  ownImage,
  product,
  running,
  scanNpmError,
  scanSbomMissing,
  upgrade,
} from "../test/fixtures";
import { clip, closesText, headline, SoftwarePage } from "./Software";

vi.mock("../api/client", () => ({
  setRunning: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const setRunningMock = vi.mocked(setRunning);

beforeEach(() => {
  setRunningMock.mockReset();
  setRunningMock.mockResolvedValue({} as ProductDetail);
});

const clear = {
  level: "clear" as const,
  newest: null,
  counts: { now: 0, soon: 0, nofix: 0, watch: 0 },
  running: [running()],
};

function state(over: Partial<ApiState<Overview>> = {}): ApiState<Overview> {
  return {
    data: overview(),
    error: undefined,
    loading: false,
    reload: vi.fn(),
    ...over,
  };
}

function soonUpgrade() {
  return product({
    level: "soon",
    running: [running({ upgrade: upgrade({ level: "soon" }) })],
  });
}

const lane = (name: string) => screen.getByRole("region", { name });
const now = Date.now();

afterEach(() => {
  window.history.replaceState(null, "", "/");
});

test("the headline counts upgrades and says what they close", () => {
  const up = (version: string, closes: number, open: number) =>
    running({ upgrade: upgrade({ version, closes, open }) });
  expect(headline(overview(), now)).toEqual({
    title: "One upgrade to do now",
    sub: "It closes all 3 open findings. It has been open for 43 days.",
  });
  // Two running versions of one product are two upgrades.
  const two = overview({
    counts: { now: 5, soon: 0, nofix: 0, watch: 0 },
    products: [product({ running: [up("8.3.37", 3, 3), up("8.1.40", 1, 2)] })],
    exposure: {},
  });
  expect(headline(two, now)).toEqual({
    title: "Two upgrades to do now",
    sub: "Together they close 4 of 5 open findings.",
  });
  // What a library's update closes is not known: no number.
  const lib = overview({ products: [product({ running: [up("", 0, 3)] })] });
  expect(headline(lib, now).sub).toBe(
    "3 findings are open. It has been open for 43 days.",
  );
});

test.each<[string, Partial<Overview>, string]>([
  [
    "soon",
    {
      products: [
        product({
          level: "soon",
          running: [running({ upgrade: upgrade({ level: "soon" }) })],
        }),
      ],
    },
    "One upgrade to do soon",
  ],
  // What is most urgent leads, also when nothing can be installed for it.
  [
    "now without an upgrade, another soon",
    {
      products: [
        product({ name: "Stuck", running: [running()] }),
        product({
          level: "soon",
          running: [running({ upgrade: upgrade({ level: "soon" }) })],
        }),
      ],
    },
    "No upgrade known for Stuck",
  ],
  [
    "waiting for a fix, another soon",
    { products: [bazarr(), soonUpgrade()] },
    "One upgrade to do soon",
  ],
  ["no fix", { products: [bazarr()] }, "Nothing to install yet"],
  [
    "watch",
    { products: [product({ level: "watch", running: [running()] })] },
    "Nothing urgent",
  ],
  ["empty watchlist", { products: [] }, "Nothing on the watchlist"],
  [
    "first scan",
    { products: [product({ ...clear, baselined: false })] },
    "First scan running",
  ],
  [
    "image not read",
    { products: [ownImage({ ...clear, scan: scanNpmError })] },
    "Nothing found so far",
  ],
  ["clear", { products: [product(clear)] }, "Nothing to patch"],
])("headline: %s", (_, over, title) => {
  const products = over.products ?? [];
  const counts = products[0]?.counts ?? clear.counts;
  expect(headline(overview({ ...over, counts }), now).title).toBe(title);
});

const exposed = (name = "Bazarr", over: Partial<ProductRow> = {}) =>
  bazarr({ id: name, name, shield: bazarr().newest, ...over });
const openFor = "3 findings are open. It has been open for 43 days.";
// inside is a product whose exploited finding is in one of its components.
const inside = (name: string, component = "openssh") =>
  exposed(name, { shield: { ...bazarr().newest!, component } });

test.each<[string, ProductRow[], string, string]>([
  ["alone", [exposed()], "Take Bazarr offline or shield it", openFor],
  [
    "beside an upgrade to do now",
    [product(), exposed()],
    "Take Bazarr offline or shield it",
    `One upgrade to do now. ${openFor}`,
  ],
  [
    "beside one to do soon",
    [soonUpgrade(), exposed()],
    "Take Bazarr offline or shield it",
    `One upgrade to do soon. ${openFor}`,
  ],
  [
    "several",
    [exposed(), product(), exposed("Radarr")],
    "Take two products offline or shield them",
    `One upgrade to do now. ${openFor}`,
  ],
  [
    "in a component, whose use Radar does not know",
    [inside("Rongo")],
    "Check whether Rongo uses openssh",
    openFor,
  ],
  [
    "in components of several",
    [inside("Rongo"), inside("Almanach", "git")],
    "Check two images for exploited packages",
    openFor,
  ],
  [
    "one hit itself beside one hit in a component",
    [inside("Rongo"), exposed()],
    "Take Bazarr offline or shield it",
    openFor,
  ],
  [
    "of a version just replaced",
    [exposed("Bazarr", { running: [running({ pending: true })] })],
    "Being checked",
    openFor,
  ],
])("the headline leads with a product to shield: %s", (_, products, t, sub) => {
  expect(headline(overview({ products }), now)).toEqual({ title: t, sub });
});

test("a lane without a fix still names a less urgent upgrade", () => {
  const p = exposed("Bazarr", {
    running: [
      running({
        version: "1.6.2",
        upgrade: upgrade({ version: "1.6.4", level: "soon" }),
      }),
    ],
  });
  render(<SoftwarePage state={state({ data: overview({ products: [p] }) })} />);
  expect(lane("Bazarr")).toHaveClass("lane-nofix");
  expect(lane("Bazarr")).toHaveTextContent("Less urgent: 1.6.2 to 1.6.4");
});

test("closesText", () => {
  const t = (closes: number, open: number) =>
    closesText(upgrade({ closes, open }));
  expect(t(0, 2)).toBe("Closes none of 2 for certain");
  expect(t(1, 3)).toBe("Closes 1 of 3 findings");
  expect(t(1, 1)).toBe("Closes the finding");
  expect(t(2, 2)).toBe("Closes both findings");
  expect(t(3, 3)).toBe("Closes all 3 findings");
});

test("a lane: what runs, what is open, what to install", () => {
  render(<SoftwarePage state={state()} />);
  expect(document.title).toBe(`Radar${sep}Software`);
  expect(screen.getByRole("link", { name: "Patch now" })).toHaveAttribute(
    "href",
    "/findings?level=now",
  );
  const php = lane("PHP");
  const l = within(php);
  expect(l.getByRole("link", { name: "PHP" })).toHaveAttribute(
    "href",
    "/p/php",
  );
  expect(php).toHaveTextContent("Running 8.3.30runtime");
  expect(php).toHaveTextContent("Upgrade to 8.3.37Closes all 3 findings");
  expect(
    l.getByRole("link", { name: "Memory corruption in stream filters" }),
  ).toHaveAttribute("href", "/v/CVE-2026-1");
  expect(l.getByText("exploited")).toHaveClass("do-now");
  expect(l.getByText("open 43 days")).toBeInTheDocument();
  expect(php.querySelectorAll(".meter .on")).toHaveLength(3);
  expect(l.getByRole("img")).toHaveAccessibleName(
    "PHP: 1 open finding, the most urgent open for 43 days",
  );
  expect(php.querySelectorAll(".xbar-now")).toHaveLength(1);
  expect(php.querySelectorAll(".xbar-closed")).toHaveLength(1);
});

test("a lane names each version, its libraries and what to beware of", () => {
  const p = product({
    running: [
      running({
        version: "3.4.0",
        line: "3.4",
        support: "eol",
        eol: "2026-05-31T12:00:00Z",
        latestInLine: "3.4.13",
        upgrade: upgrade({
          version: "3.4.12",
          open: 2,
          components: ["a"],
          check: { affected: 2, unknown: 0, complete: true },
        }),
      }),
      running({
        version: "3.5.0",
        upgrade: upgrade({
          version: "",
          closes: 0,
          open: 4,
          components: ["a", "b", "c", "d", "e"],
          componentsFirst: true,
        }),
      }),
    ],
  });
  render(<SoftwarePage state={state({ data: overview({ products: [p] }) })} />);
  const php = lane("PHP");
  expect(php).toHaveTextContent("Upgrade to 3.4.12From 3.4.0");
  expect(php).toHaveTextContent("Fixes are also out for a");
  expect(php).toHaveTextContent("Has 2 known vulnerabilities");
  expect(php).toHaveTextContent(
    "Update 5 librariesFrom 3.5.0a, b, c and 2 more",
  );
  expect(
    within(php).getByText("Line 3.4 lost support on 31.05.2026"),
  ).toHaveClass("warn-t");
});

test("a less urgent version does not count as an upgrade to do now", () => {
  const p = product({
    running: [
      ...product().running,
      running({
        version: "8.4.1",
        upgrade: upgrade({ version: "8.4.3", level: "watch" }),
      }),
    ],
  });
  const o = overview({ products: [p] });
  expect(headline(o, now).title).toBe("One upgrade to do now");
  render(<SoftwarePage state={state({ data: o })} />);
  const php = lane("PHP");
  expect(within(php).getAllByText(/^Upgrade to/)).toHaveLength(1);
  expect(php).toHaveTextContent("Less urgent: 8.4.1 to 8.4.3");
});

test("a more urgent library goes before the product's own release", () => {
  const up = upgrade({ open: 2, components: ["zlib"], componentsFirst: true });
  const o = overview({
    products: [product({ running: [running({ upgrade: up })] })],
  });
  expect(headline(o, now).sub).toMatch(/^3 findings are open/);
  render(<SoftwarePage state={state({ data: o })} />);
  const php = lane("PHP");
  expect(php).toHaveTextContent("Update zlib8.3.37 closes 1 of 2 findings");
  expect(php).not.toHaveTextContent("Upgrade to");
});

test("an urgent finding without a known fix claims no upgrade", () => {
  const p = product({ level: "nofix", running: [running()] });
  p.newest = {
    ...p.newest!,
    level: "nofix",
    fixedIn: "",
    nofixReason: "unknown",
  };
  const o = overview({ products: [p] });
  expect(headline(o, now).title).toBe("Nothing to install yet");
  render(<SoftwarePage state={state({ data: o })} />);
  expect(lane("PHP")).toHaveClass("lane-nofix");
  expect(lane("PHP")).toHaveTextContent(
    "no fix yetno release with the fix known",
  );
});

test("a fix only in a prerelease is no upgrade", () => {
  const o = overview({ products: [product(), bazarr()] });
  render(<SoftwarePage state={state({ data: o })} />);
  const l = lane("Bazarr");
  expect(l).toHaveTextContent(
    "no stable fix yetonly in prerelease 1.6.3-beta.11",
  );
  expect(l).not.toHaveTextContent(/Upgrade to/);
  expect(screen.getByRole("link", { name: "No fix yet" })).toHaveAttribute(
    "href",
    "/findings?level=nofix",
  );
});

test("a finding nobody described is named by its ID, once", () => {
  const p = product();
  p.newest = { ...p.newest!, summary: "" };
  render(<SoftwarePage state={state({ data: overview({ products: [p] }) })} />);
  const link = screen.getByRole("link", { name: "CVE-2026-1" });
  expect(link).toHaveAttribute("title", "");
});

test("tiles count the open findings per action", () => {
  render(<SoftwarePage state={state()} />);
  const tile = (name: RegExp) => screen.getByRole("link", { name });
  const soon = tile(/^Patch soon 2/);
  expect(soon).toHaveTextContent("2in 1 product");
  expect(soon).toHaveAttribute("href", "/findings?level=soon");
  expect(soon.querySelectorAll(".seg-soon")).toHaveLength(2);
  // Nothing open: no colour, no products.
  const watch = tile(/^Watch 0/);
  expect(watch).toHaveTextContent(/^Watch0$/);
  expect(soon).toHaveClass("fig fig-soon", { exact: true });
  expect(watch).toHaveClass("fig", { exact: true });
});

test.each([
  [0, 0],
  [12, 1],
  [299, 23],
  [300, 24],
])("the meter: an upgrade closing %i of 300 fills %i of 24", (closes, on) => {
  const up = upgrade({ closes, open: 300 });
  const p = product({ running: [running({ upgrade: up })] });
  render(<SoftwarePage state={state({ data: overview({ products: [p] }) })} />);
  expect(lane("PHP").querySelectorAll(".meter i")).toHaveLength(24);
  expect(lane("PHP").querySelectorAll(".meter .on")).toHaveLength(on);
});

test("a long list of quiet products folds", () => {
  const products = Array.from({ length: 10 }, (_, i) =>
    product({ id: `p${i}`, name: `Quiet ${i}`, ...clear }),
  );
  render(<SoftwarePage state={state({ data: overview({ products }) })} />);
  expect(screen.queryByRole("link", { name: "Quiet 9" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Show 2 more" }));
  expect(screen.getByRole("link", { name: "Quiet 9" })).toBeInTheDocument();
});

test("groups go by urgency; products with nothing open are listed apart", () => {
  const current = [running({ behind: false })];
  const products = [
    product({ id: "zz", name: "Zed", ...clear, running: current }),
    product({ id: "w", name: "Watcher", level: "watch" }),
    product({ id: "up1", name: "Upper", ...clear }),
    product({ id: "f", name: "Fresh", ...clear, baselined: false }),
    bazarr(),
    product({ id: "java", name: "Java", level: "now" }),
    // A latest with known vulnerabilities is no update worth naming.
    product({
      id: "risky",
      name: "Risky",
      ...clear,
      latestCheck: { affected: 2, unknown: 0, complete: true },
    }),
    ownImage({
      id: "part",
      name: "part",
      ...clear,
      running: current,
      scan: scanNpmError,
    }),
  ];
  render(<SoftwarePage state={state({ data: overview({ products }) })} />);
  expect(
    [...document.querySelectorAll(".lane h3")].map((h) => h.textContent),
  ).toEqual(["Java", "Bazarr", "Watcher"]);
  const quiet = screen
    .getByRole("heading", { name: "Nothing open" })
    .closest("section")!;
  // What is worth knowing goes first.
  expect(
    within(quiet)
      .getAllByRole("listitem")
      .map((li) => li.textContent),
  ).toEqual([
    "part 8.3.30scan incomplete: npm unknown: package-lock.json: 404 Not Found",
    "Upper 8.3.308.6.0 is out Done",
    "Risky 8.3.30",
    "Zed 8.3.30",
  ]);
  expect(quiet).not.toHaveTextContent("Fresh");
  // Radar cannot know there is nothing open before the first scan.
  expect(
    screen
      .getByRole("heading", { name: "Waiting for the first scan" })
      .closest("section"),
  ).toHaveTextContent("Fresh");
});

const doneButtons = () => screen.queryAllByRole("button", { name: "Done" });

async function confirmDone(reload: () => void) {
  fireEvent.click(screen.getByRole("button", { name: "Done" }));
  expect(setRunningMock).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Yes" }));
  await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
}

test("Done moves the running version to the upgrade", async () => {
  const s = state();
  render(<SoftwarePage state={s} />);
  await confirmDone(s.reload);
  expect(setRunningMock.mock.calls).toEqual([["php", "8.3.30", "8.3.37"]]);
});

test("Done moves a quiet product's version to the latest", async () => {
  const s = state({ data: overview({ products: [product(clear)] }) });
  render(<SoftwarePage state={s} />);
  expect(doneButtons()[0].closest("a")).toBeNull();
  await confirmDone(s.reload);
  expect(setRunningMock.mock.calls).toEqual([["php", "8.3.30", "8.6.0"]]);
});

const agentOnly = { manual: false, reported: true };

test.each<[string, Parameters<typeof product>[0], RegExp]>([
  [
    "an agent's version with an upgrade",
    { running: [running({ ...agentOnly, upgrade: upgrade() })] },
    /Upgrade to 8\.3\.37/,
  ],
  [
    "a library to update",
    {
      running: [
        running({ upgrade: upgrade({ version: "", components: ["zlib"] }) }),
      ],
    },
    /Update zlib/,
  ],
  [
    "two quiet versions",
    { ...clear, running: [running(), running({ version: "8.4.1" })] },
    /8\.6\.0 is out/,
  ],
  [
    "an own image",
    { origin: "image", running: [running({ upgrade: upgrade() })] },
    /Upgrade to 8\.3\.37/,
  ],
])("no Done for %s", (_, over, text) => {
  const o = overview({ products: [product(over)] });
  const { container } = render(<SoftwarePage state={state({ data: o })} />);
  expect(container).toHaveTextContent(text);
  expect(doneButtons()).toHaveLength(0);
});

test("a version not judged yet is being checked, not clean", () => {
  const pending = [running({ pending: true })];
  const o = overview({
    counts: clear.counts,
    products: [
      product({ ...clear, running: pending }),
      product({ id: "z", name: "Zed", ...clear }),
    ],
  });
  expect(headline(o, now).title).toBe("Being checked");
  const { rerender } = render(<SoftwarePage state={state({ data: o })} />);
  const section = (name: string) =>
    screen.getByRole("heading", { name, level: 2 }).closest("section");
  expect(section("Nothing open")).toHaveTextContent(/^Nothing openZed/);
  expect(section("Being checked")).toHaveTextContent(
    /^Being checkedPHP 8\.3\.30$/,
  );
  // Not judged is not clean: no green dot.
  expect(section("Being checked")!.querySelector(".dot-ok")).toBeNull();

  // With something open for another version it says so in its lane.
  const busy = product({ running: [...product().running, ...pending] });
  rerender(
    <SoftwarePage state={state({ data: overview({ products: [busy] }) })} />,
  );
  expect(within(lane("PHP")).getByText("Being checked")).toHaveClass("l2");
});

test("just upgraded: the old version's findings ask for nothing more", () => {
  const p = product({ running: [running({ pending: true })] });
  const o = overview({ products: [p] });
  expect(headline(o, now).title).toBe("Being checked");
  render(<SoftwarePage state={state({ data: o })} />);
  expect(lane("PHP")).toHaveTextContent(
    "No upgrade known yetThe running version is being checked",
  );
  expect(lane("PHP")).not.toHaveTextContent("The advisory names");
});

test("a judged version's urgent finding stays while another version is checked", () => {
  const stuck = product({
    running: [
      running({ version: "1.0" }),
      running({ version: "1.1", pending: true }),
    ],
  });
  const soon = product({
    id: "z",
    name: "Zed",
    level: "soon",
    running: [running({ upgrade: upgrade({ level: "soon" }) })],
  });
  expect(headline(overview({ products: [stuck, soon] }), now).title).toBe(
    "No upgrade known for PHP",
  );
  const o = overview({ products: [stuck] });
  expect(headline(o, now).title).toBe("Nothing to install yet");
  render(<SoftwarePage state={state({ data: o })} />);
  expect(lane("PHP")).toHaveTextContent(
    "No upgrade knownThe advisory names 8.3.36",
  );
  expect(within(lane("PHP")).getByText("Being checked")).toHaveClass("l2");
});

test("an own image not fully read says so in its lane", () => {
  const products = [
    ownImage({ id: "found", name: "found", scan: scanSbomMissing }),
    ownImage({ id: "done", name: "done" }),
  ];
  render(<SoftwarePage state={state({ data: overview({ products }) })} />);
  expect(
    within(lane("found")).getByText(
      "Scan incomplete: Contents unknown: no SBOM attestation in the image",
    ),
  ).toHaveClass("warn-t");
  expect(lane("done")).not.toHaveTextContent(/Scan incomplete/);
});

test("activity and sources", () => {
  const o = overview();
  o.activity.push(
    ...Array.from({ length: 9 }, (_, i) => ({
      at: hoursAgo(3 + i),
      kind: "release",
      productId: "php",
      vulnId: "",
      text: `8.3.${i} released`,
    })),
  );
  o.sources.push({
    source: "nvd",
    lastOk: null,
    lastErr: o.generatedAt,
    error: "rate limited",
    healthy: false,
  });
  render(<SoftwarePage state={state({ data: o })} />);
  expect(
    screen.getByRole("link", { name: "CVE-2026-1 affects php 8.3.30" }),
  ).toHaveAttribute("href", "/v/CVE-2026-1");
  expect(screen.queryByText(/8\.3\.8 released/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Show 2 more" }));
  expect(screen.getByText(/8\.3\.8 released/)).toBeInTheDocument();

  expect(screen.getByText("1 of 2 working")).toBeInTheDocument();
  const sources = screen
    .getByRole("heading", { name: "Sources" })
    .closest("section")!;
  expect(
    within(sources)
      .getAllByRole("listitem")
      .map((li) => li.textContent),
  ).toEqual([
    "nvdfailing: rate limited, never answered",
    "osvlast answer 1 h ago",
  ]);
});

test("loading shows skeletons; errors keep the data", () => {
  const reload = vi.fn();
  const { container, rerender } = render(
    <SoftwarePage state={state({ data: undefined, loading: true })} />,
  );
  expect(container.querySelectorAll(".skeleton").length).toBeGreaterThan(0);
  expect(screen.getByRole("heading", { name: "Software" })).toBeInTheDocument();
  expect(document.title).toBe(`Radar${sep}Software`);

  rerender(
    <SoftwarePage state={state({ error: new Error("offline"), reload })} />,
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

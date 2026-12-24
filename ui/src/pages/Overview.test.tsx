import { fireEvent, render, screen, within } from "@testing-library/react";

import type {
  ListingFeed,
  ListingRow,
  NetworkCounts,
  Overview,
} from "../api/types";
import type { ApiState } from "../data";
import {
  bazarr,
  hoursAgo,
  overview,
  product,
  running,
  upgrade,
} from "../test/fixtures";
import { OverviewPage } from "./Overview";

function feed(name: string): ListingFeed {
  return {
    feed: name,
    detail: "",
    firstSeen: hoursAgo(60),
    lastSeen: hoursAgo(0.21),
    goneAt: null,
  };
}

function listing(over: Partial<ListingRow> = {}): ListingRow {
  return {
    id: 1,
    subject: "198.51.100.80",
    names: ["mail.example.net", "example.net"],
    entryIds: [1],
    feeds: [feed("blocklist_de"), feed("cins")],
    firstSeen: hoursAgo(60),
    lastSeen: hoursAgo(0.21),
    resolvedAt: null,
    muted: false,
    muteToken: "tok",
    network: null,
    ...over,
  };
}

function network(over: Partial<NetworkCounts> = {}): NetworkCounts {
  return {
    entries: 5,
    unchecked: 0,
    lastChecked: hoursAgo(2.5),
    listings: [],
    ...over,
  };
}

const clear = {
  level: "clear",
  counts: { now: 0, soon: 0, nofix: 0, watch: 0 },
  newest: null,
} as const;

function show(
  over: Partial<Overview> = {},
  state: Partial<ApiState<Overview>> = {},
) {
  const s: ApiState<Overview> = {
    data: overview({ network: network(), ...over }),
    error: undefined,
    loading: false,
    reload: vi.fn(),
    ...state,
  };
  return { ...render(<OverviewPage state={s} />), state: s };
}

const region = (name: string) => within(screen.getByRole("region", { name }));

test("lists a row per product and listing, now before soon, newest first", () => {
  const soon = product({ id: "java", name: "Java", level: "soon" });
  soon.running = [running({ upgrade: upgrade({ level: "soon" }) })];
  soon.due = { ...soon.newest!, vulnId: "CVE-2026-2", level: "soon" };
  show({
    products: [soon, bazarr(), product()],
    network: network({
      listings: [listing(), listing({ id: 2, muted: true })],
    }),
  });
  expect(
    screen.getByText("3 things need action, 2 of them now"),
  ).toBeInTheDocument();
  const rows = region("Needs action").getAllByRole("listitem");
  expect(rows).toHaveLength(3);

  expect(rows[0]).toHaveTextContent("Act now");
  expect(rows[0]).toHaveTextContent("mail.example.net, example.net");
  expect(rows[0]).toHaveTextContent("On 2 feeds: blocklist.de, CINS Army");
  expect(
    within(rows[0]).getByRole("link", { name: "198.51.100.80" }),
  ).toHaveAttribute("href", "/a/198.51.100.80");

  expect(rows[1]).toHaveTextContent("Patch now");
  expect(rows[1]).toHaveTextContent("Upgrade to 8.3.37");
  expect(rows[1]).toHaveTextContent("Closes all 3 findings");
  // Since the finding of an earlier version, not since the newest one.
  expect(rows[1]).toHaveTextContent("43 days");
  expect(within(rows[1]).getByRole("link", { name: "PHP" })).toHaveAttribute(
    "href",
    "/p/php",
  );
  expect(
    within(rows[1]).getByRole("link", { name: "CVE-2026-1" }),
  ).toHaveAttribute("href", "/v/CVE-2026-1");

  expect(rows[2]).toHaveTextContent("Patch soon");
  expect(rows[2]).toHaveTextContent("CVE-2026-2");
});

test("says what to do for several versions, libraries and no upgrade", () => {
  show({
    products: [
      product({
        running: [
          running({ version: "8.4.1", upgrade: upgrade({ version: "8.4.9" }) }),
          running({ version: "8.3.30", upgrade: upgrade() }),
          running({ version: "8.2.1", upgrade: upgrade({ level: "watch" }) }),
        ],
      }),
      product({
        id: "lib",
        name: "Lib",
        running: [
          running({ upgrade: upgrade({ version: "", components: ["zlib"] }) }),
        ],
      }),
      product({ id: "none", name: "None", running: [running()] }),
      product({
        id: "new",
        name: "New",
        running: [running({ pending: true })],
      }),
    ],
  });
  const row = (name: string) =>
    region("Needs action").getByRole("link", { name }).closest("li")!;
  expect(row("PHP")).toHaveTextContent(
    "Upgrade to 8.4.9From 8.4.1, closes the finding",
  );
  expect(row("PHP")).toHaveTextContent(
    "Upgrade to 8.3.37From 8.3.30, closes the finding",
  );
  expect(row("PHP")).not.toHaveTextContent("From 8.2.1");
  expect(row("Lib")).toHaveTextContent("Update zlib");
  expect(row("None")).toHaveTextContent("No release with the fix known");
  expect(row("New")).toHaveTextContent("The running version is being checked");
  expect(
    screen.getByText("4 things need action, all of them now"),
  ).toBeInTheDocument();
});

test("a cell per product, most urgent first, unread ones not clear", () => {
  show({
    products: [
      product({ ...clear, id: "java", name: "Java" }),
      product({ ...clear, id: "new", name: "New", baselined: false }),
      bazarr(),
      product(),
    ],
  });
  const software = region("Software");
  expect(software.getByText("4 products")).toBeInTheDocument();
  const cells = software
    .getAllByRole("listitem")
    .map((li) => within(li).getByRole("link"));
  expect(cells.map((c) => c.getAttribute("aria-label"))).toEqual([
    "PHP, now",
    "Bazarr, no fix yet",
    "New, not fully checked",
    "Java, nothing open",
  ]);
  expect(cells[0]).toHaveAttribute("href", "/p/php");
  expect(screen.getByText("nothing open").textContent).toBe("1 nothing open");

  // One tab stop, the arrow keys go along the cells.
  expect(cells.map((c) => c.tabIndex)).toEqual([0, -1, -1, -1]);
  cells[0].focus();
  fireEvent.keyDown(cells[0], { key: "ArrowRight" });
  expect(cells[1]).toHaveFocus();
  expect(cells.map((c) => c.tabIndex)).toEqual([-1, 0, -1, -1]);
  expect(software.getByText("Bazarr, no fix yet")).toBeInTheDocument();
  fireEvent.keyDown(cells[1], { key: "ArrowLeft" });
  fireEvent.keyDown(cells[0], { key: "ArrowLeft" });
  fireEvent.keyDown(cells[0], { key: "ArrowDown" });
  expect(cells[0]).toHaveFocus();
  fireEvent.mouseEnter(cells[3]);
  expect(software.getByText("Java, nothing open")).toBeInTheDocument();
  fireEvent.mouseLeave(cells[3].closest("ul")!);
  expect(software.queryByText("Java, nothing open")).toBeNull();
});

test("what is muted needs no action", () => {
  const php = product();
  const soon = { ...php.newest!, vulnId: "CVE-2026-3", level: "soon" } as const;
  show({
    products: [
      product({ due: null }),
      // The upgrade is as urgent as the muted finding.
      product({ id: "partly", name: "Partly", due: soon }),
    ],
  });
  const rows = region("Needs action").getAllByRole("listitem");
  expect(rows).toHaveLength(1);
  expect(rows[0]).toHaveTextContent("Patch soon");
  expect(rows[0]).toHaveTextContent("Upgrade to 8.3.37");
  expect(rows[0]).toHaveTextContent("CVE-2026-3");
  expect(screen.getByRole("link", { name: "PHP, muted" })).toBeInTheDocument();
  expect(
    screen.getByRole("link", { name: "Partly, soon" }),
  ).toBeInTheDocument();
});

test.each<[string, Partial<Overview>]>([
  ["a product", { products: [product({ ...clear, baselined: false })] }],
  [
    "an address",
    { products: [product(clear)], network: network({ unchecked: 1 }) },
  ],
])("no all-clear while %s is not checked", (_, over) => {
  show(over);
  expect(screen.getByText(/^Nothing found so far/)).toBeInTheDocument();
  expect(screen.queryByText("Nothing needs action")).toBeNull();
  expect(screen.queryByText(/Nothing to install/)).toBeNull();
});

test("the arrow keys with a modifier stay the browser's", () => {
  show({ products: [product(), bazarr()] });
  const [first] = region("Software").getAllByRole("link", { name: /, / });
  first.focus();
  // fireEvent returns false once the default is prevented.
  for (const key of ["altKey", "metaKey"])
    expect(fireEvent.keyDown(first, { key: "ArrowRight", [key]: true })).toBe(
      true,
    );
  expect(first).toHaveFocus();
});

test("clean addresses are one sentence", () => {
  show({ products: [product(clear)] });
  expect(region("Network").getByText(/All 5 clean/)).toHaveTextContent(
    "All 5 clean, checked 2 h ago",
  );
  expect(screen.getByText("Nothing needs action")).toBeInTheDocument();
  expect(
    region("Needs action").getByText(/Nothing to install/),
  ).toBeInTheDocument();
});

test.each<[string, Partial<NetworkCounts>, string]>([
  ["one entry", { entries: 1 }, "Clean, checked 2 h ago"],
  [
    "an unchecked one",
    { unchecked: 1 },
    "1 not checked yet, 4 clean, checked 2 h ago",
  ],
  [
    "a listed one",
    { listings: [listing({ entryIds: [1, 2] })] },
    "2 of 5 on threat feeds, 3 clean",
  ],
  [
    "a muted one",
    { listings: [listing({ muted: true })] },
    "1 listed, muted, 4 clean, checked 2 h ago",
  ],
])("sums up the network: %s", (_, over, text) => {
  show({ network: network(over) });
  expect(screen.getByRole("region", { name: "Network" })).toHaveTextContent(
    text,
  );
});

test("offers to add an address when none is watched", () => {
  show({ network: network({ entries: 0, lastChecked: null }), products: [] });
  expect(
    region("Network").getByRole("link", { name: "Add an address" }),
  ).toHaveAttribute("href", "/network");
  expect(screen.getByText("Nothing on the watchlist.")).toBeInTheDocument();
});

test("the placeholder has as many cells as the last visit and claims nothing", () => {
  show({ products: [product(), bazarr()] }).unmount();
  const { container } = show({}, { data: undefined });
  expect(container.querySelectorAll(".cells .cell")).toHaveLength(2);
  expect(screen.queryByText(/clean|Nothing/)).toBeNull();
  expect(
    screen.getByRole("heading", { level: 1, name: "Overview" }),
  ).toBeInTheDocument();
});

test("works without storage", () => {
  const get = vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
    throw new Error("denied");
  });
  const set = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new Error("denied");
  });
  const { container, unmount } = show({}, { data: undefined });
  expect(container.querySelectorAll(".cells .cell")).toHaveLength(40);
  unmount();
  show();
  expect(region("Software").getByText("1 product")).toBeInTheDocument();
  get.mockRestore();
  set.mockRestore();
});

test("a failed load can be retried", () => {
  const { state, container } = show(
    {},
    { data: undefined, error: new Error("boom") },
  );
  expect(screen.getByRole("alert")).toHaveTextContent("Could not load: boom");
  expect(container.querySelector(".skeleton")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(state.reload).toHaveBeenCalled();
});

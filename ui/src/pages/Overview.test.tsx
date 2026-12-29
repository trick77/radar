import { fireEvent, render, screen, within } from "@testing-library/react";

import type {
  ExposureRow,
  ListingFeed,
  ListingRow,
  Overview,
  WatchedRow,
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

function network(over: Partial<Overview["network"]> = {}): Overview["network"] {
  return {
    entries: 5,
    unchecked: 0,
    lastChecked: hoursAgo(2.5),
    listings: [],
    ended: [],
    watched: [],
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

const title = "Open over the last 30 days";

// watched is n entries without a listing.
const watched = (n: number, over: Partial<WatchedRow> = {}): WatchedRow[] =>
  Array.from({ length: n }, (_, i) => ({
    id: i + 1,
    value: `203.0.113.${i + 1}`,
    standing: "clean",
    feeds: 0,
    ...over,
  }));

const closing = (container: HTMLElement) =>
  container.querySelector(".hist-closing")!.textContent.trim();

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
  ).toHaveAttribute("href", "/network");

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

test("the history stands above what needs action", () => {
  show();
  expect(
    screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent),
  ).toEqual([title, "Needs action"]);
  const history = region(title);
  expect(history.getByRole("link", { name: "PHP" })).toHaveAttribute(
    "href",
    "/p/php",
  );
  expect(
    history.getByRole("img", { name: "PHP: now, open for 43 days" }),
  ).toBeInTheDocument();
});

test("a listing's row is named by its address, not by the watched domain", () => {
  show({
    products: [],
    network: network({
      entries: 2,
      listings: [listing()],
      ended: [
        listing({
          id: 2,
          subject: "2001:db8:40::/48",
          names: ["example.org"],
          entryIds: [2],
          resolvedAt: hoursAgo(30),
        }),
      ],
      watched: [
        { id: 1, value: "example.net", standing: "listed", feeds: 2 },
        { id: 2, value: "example.org", standing: "clean", feeds: 0 },
      ],
    }),
  });
  const rows = region(title).getAllByRole("listitem");
  expect(rows).toHaveLength(2);
  ["198.51.100.80", "2001:db8:40::/48"].forEach((name, i) => {
    const link = within(rows[i]).getByRole("link");
    expect(link).toHaveAccessibleName(name);
    expect(link).toHaveAttribute("href", "/network");
  });
  expect(region(title).queryByText(/example/)).toBeNull();
  expect(region(title).queryByTitle(/example/)).toBeNull();
});

const quietProduct = (id: string, over = {}) =>
  product({ ...clear, id, name: id, ...over });

const closedExposure: ExposureRow = {
  vulnId: "CVE-2026-9",
  action: "now",
  from: hoursAgo(240),
  to: hoursAgo(48),
  muted: false,
};

test.each<[string, Partial<Overview>, string]>([
  [
    "products and addresses, the unread by name",
    {
      products: [
        product(),
        quietProduct("Java"),
        quietProduct("Immich", { baselined: false }),
        quietProduct("Outline", { running: [running({ pending: true })] }),
      ],
      network: network({
        watched: [
          ...watched(1),
          { id: 9, value: "example.net", standing: "unchecked", feeds: 0 },
        ],
      }),
    },
    "3 products and 2 addresses had nothing open in these 30 days. 3 are not fully checked yet: Immich, Outline, example.net.",
  ],
  [
    "one of each",
    {
      products: [quietProduct("Immich", { baselined: false })],
      network: network({ watched: watched(1) }),
    },
    "1 product and 1 address had nothing open in these 30 days. 1 is not fully checked yet: Immich.",
  ],
  [
    "only addresses when every product has a row",
    { network: network({ watched: watched(2) }) },
    "2 addresses had nothing open in these 30 days.",
  ],
  [
    "only products when every address has a row",
    {
      products: [quietProduct("Java"), quietProduct("zlib")],
      network: network({ watched: watched(1), listings: [listing()] }),
    },
    "2 products had nothing open in these 30 days.",
  ],
  ["nothing when all have a row", {}, ""],
  [
    "nothing of the unread that has something open",
    { products: [product({ baselined: false })] },
    "",
  ],
  [
    "the unread behind closed rows, without counting them",
    {
      products: [
        quietProduct("Immich", { running: [running({ pending: true })] }),
        quietProduct("Java"),
      ],
      exposure: { Immich: [closedExposure], Java: [closedExposure] },
      network: network({
        ended: [listing({ resolvedAt: hoursAgo(48) })],
        watched: watched(1, { value: "example.net", standing: "unchecked" }),
      }),
    },
    "2 are not fully checked yet: Immich, example.net.",
  ],
  [
    "products, and offers an address when none is watched",
    { products: [quietProduct("Java")], network: network({ entries: 0 }) },
    "1 product had nothing open in these 30 days. No address is watched yet. Add an address",
  ],
  [
    "addresses without a product",
    { products: [], network: network({ watched: watched(1) }) },
    "1 address had nothing open in these 30 days.",
  ],
  [
    "that nothing is watched at all",
    { products: [], network: network({ entries: 0 }) },
    "Nothing on the watchlist. Add an address",
  ],
])("the closing sentence says %s", (_, over, want) => {
  const { container } = show(over);
  expect(closing(container)).toBe(want);
});

test("without a row the sentence stands in for the chart", () => {
  const { container } = show({ products: [quietProduct("Java")] });
  expect(
    region(title).getByText("Nothing was open in these 30 days."),
  ).toBeInTheDocument();
  expect(container.querySelector(".axis")).toBeNull();
  expect(closing(container)).toBe(
    "1 product had nothing open in these 30 days.",
  );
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

test("nothing found and everything checked is an all-clear", () => {
  show({ products: [product(clear)] });
  expect(screen.getByText("Nothing needs action")).toBeInTheDocument();
  expect(
    region("Needs action").getByText(/Nothing to install/),
  ).toBeInTheDocument();
});

test("offers to add an address when none is watched", () => {
  show({ network: network({ entries: 0, lastChecked: null }) });
  expect(
    region(title).getByRole("link", { name: "Add an address" }),
  ).toHaveAttribute("href", "/network");
});

// bonesOf counts the rows of the placeholder.
const bonesOf = (container: HTMLElement) =>
  container.querySelectorAll(".hist-rows > li .hist-name .skeleton").length;

test("the placeholder has as many rows as the last visit and claims nothing", () => {
  show({ network: network({ listings: [listing()] }) }).unmount();
  const { container } = show({}, { data: undefined });
  expect(bonesOf(container)).toBe(2);
  expect(screen.getByText(title)).toBeInTheDocument();
  expect(screen.getByText("today")).toBeInTheDocument();
  expect(container.querySelectorAll(".hist-closing .skeleton")).toHaveLength(1);
  expect(screen.queryByText(/clean|Nothing/)).toBeNull();
  expect(
    screen.getByRole("heading", { level: 1, name: "Overview" }),
  ).toBeInTheDocument();
});

test("the placeholder has no chart after a visit without rows", () => {
  show({ products: [] }).unmount();
  const { container } = show({}, { data: undefined });
  expect(container.querySelector(".axis")).toBeNull();
  expect(container.querySelectorAll(".hist-none .skeleton")).toHaveLength(1);
});

test("works without storage", () => {
  const get = vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
    throw new Error("denied");
  });
  const set = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new Error("denied");
  });
  const { container, unmount } = show({}, { data: undefined });
  expect(bonesOf(container)).toBe(8);
  unmount();
  show();
  expect(region(title).getAllByRole("listitem")).toHaveLength(1);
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

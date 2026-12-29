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

// rosterOf is a row's name, link, mark and word.
const rosterOf = (name: string) =>
  region(name)
    .getAllByRole("listitem")
    .map((li) => {
      const link = within(li).getByRole("link");
      return [
        link.textContent,
        link.getAttribute("href"),
        li.className,
        li.querySelector(".word")?.textContent,
      ];
    });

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

test("every product by name, most urgent first, then by name", () => {
  const due = (level: "now" | "soon" | "watch") => ({
    ...product().newest!,
    level,
  });
  const { container } = show({
    products: [
      product({ ...clear, id: "zlib", name: "zlib" }),
      product({ ...clear, id: "java", name: "Java" }),
      product({ ...clear, id: "new", name: "New", baselined: false }),
      product({ id: "quiet", name: "Quiet", due: null }),
      product({ id: "grafana", name: "Grafana", due: due("watch") }),
      bazarr(),
      product({ id: "next", name: "Nextcloud", due: due("soon") }),
      product(),
      product({ id: "gitea", name: "Gitea" }),
    ],
  });
  const software = region("Software");
  expect(software.getByText("9 products")).toBeInTheDocument();
  expect(rosterOf("Software")).toEqual([
    ["Gitea", "/p/gitea", "need is-now", "now"],
    ["PHP", "/p/php", "need is-now", "now"],
    ["Nextcloud", "/p/next", "need is-soon", "soon"],
    ["Bazarr", "/p/bazarr", "need is-nofix", "no fix yet"],
    ["Grafana", "/p/grafana", "need is-watch", "to watch"],
    ["Quiet", "/p/quiet", "need is-muted", "muted"],
    ["New", "/p/new", "need is-open", "not fully checked"],
    ["Java", "/p/java", "", undefined],
    ["zlib", "/p/zlib", "", undefined],
  ]);
  expect(container.querySelector(".roster-sum")!.textContent).toBe(
    "2 now, 1 soon, 1 no fix yet, 1 to watch, 1 muted, 1 not fully checked, 2 nothing open",
  );
});

test("the summary leaves out the standings nobody has", () => {
  const { container } = show({ products: [product(clear), bazarr()] });
  expect(container.querySelector(".roster-sum")!.textContent).toBe(
    "1 no fix yet, 1 nothing open",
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
  expect(rosterOf("Software")).toEqual([
    ["Partly", "/p/partly", "need is-soon", "soon"],
    ["PHP", "/p/php", "need is-muted", "muted"],
  ]);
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

test("every watched entry by value, in the hub's order", () => {
  show({
    network: network({
      watched: [
        { id: 5, value: "203.0.113.14", standing: "listed", feeds: 2 },
        { id: 4, value: "203.0.113.15", standing: "listed", feeds: 1 },
        { id: 3, value: "198.51.100.7", standing: "muted", feeds: 0 },
        { id: 2, value: "example.net", standing: "unchecked", feeds: 0 },
        { id: 1, value: "2001:db8:41::/48", standing: "clean", feeds: 0 },
      ],
    }),
  });
  expect(region("Network").getByText("5 entries")).toBeInTheDocument();
  expect(rosterOf("Network")).toEqual([
    ["203.0.113.14", "/network", "need is-now", "on 2 threat feeds"],
    ["203.0.113.15", "/network", "need is-now", "on 1 threat feed"],
    ["198.51.100.7", "/network", "need is-muted", "listed, muted"],
    ["example.net", "/network", "need is-open", "not checked yet"],
    ["2001:db8:41::/48", "/network", "", undefined],
  ]);
  expect(region("Network").getByText(/^Checked/)).toHaveTextContent(
    "Checked 2 h ago",
  );
});

test("says nothing about a check before the first one", () => {
  show({ network: network({ unchecked: 5, lastChecked: null }) });
  expect(region("Network").queryByText(/^Checked/)).toBeNull();
});

test("offers to add an address when none is watched", () => {
  show({ network: network({ entries: 0, lastChecked: null }), products: [] });
  expect(
    region("Network").getByRole("link", { name: "Add an address" }),
  ).toHaveAttribute("href", "/network");
  expect(screen.getByText("Nothing on the watchlist.")).toBeInTheDocument();
});

// bonesOf counts the names of each roster of the placeholder.
const bonesOf = (container: HTMLElement) =>
  [...container.querySelectorAll(".roster")].map(
    (r) => r.querySelectorAll(".skeleton").length,
  );

test("the placeholder has as many names as the last visit and claims nothing", () => {
  show({
    products: [product(), bazarr()],
    network: network({ entries: 3 }),
  }).unmount();
  const { container } = show({}, { data: undefined });
  expect(bonesOf(container)).toEqual([2, 3]);
  expect(container.querySelectorAll(".roster-sum .skeleton")).toHaveLength(2);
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
  expect(bonesOf(container)).toEqual([40, 4]);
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

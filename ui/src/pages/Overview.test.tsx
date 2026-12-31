import { fireEvent, render, screen, within } from "@testing-library/react";

import type {
  ActivityRow,
  ListingFeed,
  ListingRow,
  NewestFinding,
  Overview,
  WatchedAddress,
  WatchedRow,
} from "../api/types";
import type { ApiState } from "../data";
import {
  bazarr,
  figures,
  hoursAgo,
  overview,
  product,
  running,
  scanNpmError,
  upgrade,
} from "../test/fixtures";
import { OverviewPage } from "./Overview";

// The page remembers its measures.
beforeEach(() => localStorage.clear());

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

const entry = (
  id: number,
  standing: WatchedRow["standing"] = "clean",
): WatchedRow => ({
  id,
  value: `203.0.113.${id}`,
  standing,
  feeds: standing === "listed" ? id : 0,
  addresses: [],
});

const leadsTo = (
  address: string,
  standing: WatchedRow["standing"] = "clean",
): WatchedAddress => ({
  address,
  standing,
  feeds: standing === "listed" ? 2 : 0,
});

const domain = (
  addresses: WatchedAddress[],
  standing?: WatchedRow["standing"],
): WatchedRow => ({
  ...entry(1, standing),
  value: "www.example.org",
  addresses,
});

function network(over: Partial<Overview["network"]> = {}): Overview["network"] {
  const watched = over.watched ?? [entry(1), entry(2)];
  return {
    entries: watched.length,
    unchecked: 0,
    lastChecked: hoursAgo(2.5),
    listings: [],
    ended: [],
    watched,
    ...over,
  };
}

const clear = {
  level: "clear",
  counts: { now: 0, soon: 0, nofix: 0, watch: 0 },
  newest: null,
} as const;

const quiet = (name: string, over = {}) =>
  product({ ...clear, id: name.toLowerCase(), name, ...over });

const found = (over: Partial<NewestFinding> = {}): NewestFinding => ({
  ...product().newest!,
  ...over,
});

const soonProduct = (name: string) =>
  product({
    id: name.toLowerCase(),
    name,
    running: [running({ upgrade: upgrade({ level: "soon" }) })],
    level: "soon",
    newest: found({ vulnId: "CVE-2026-2", level: "soon", triggers: ["high"] }),
  });

// exposed is Bazarr with an exploit out for its critical: nothing to install,
// so it has to be shielded.
const exposed = (over = {}) => {
  const p = bazarr(over);
  return {
    ...p,
    due: null,
    shield: { ...p.newest!, triggers: ["exploit", "critical"] },
  };
};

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
const rowsOf = (name: string) => region(name).getAllByRole("listitem");

// row is the action row that names product.
const row = (product: string) =>
  rowsOf("Needs action").find((r) =>
    new RegExp(`\\b${product}\\b`).test(
      within(r).getByRole("link").textContent,
    ),
  )!;

// expectHead checks the headline and the line below it, null for none.
function expectHead(title: string, lead: string | null) {
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(title);
  expect(document.querySelector(".lead")?.textContent ?? null).toBe(lead);
}

test("lists a row per product and listing, now before soon, newest first", () => {
  show({
    products: [soonProduct("Java"), bazarr(), product()],
    network: network({
      listings: [listing(), listing({ id: 2, muted: true })],
    }),
  });
  expectHead("3 actions needed", "2 of them now");
  const rows = rowsOf("Needs action");
  expect(rows).toHaveLength(3);

  expect(rows[0]).toHaveTextContent(
    "ListedCheck the host behind 198.51.100.80mail.example.net, example.net",
  );
  expect(rows[0]).toHaveTextContent("On 2 feeds: blocklist.de, CINS Army");
  expect(rows[0]).toHaveTextContent("open 2 days");

  expect(rows[1]).toHaveTextContent(
    "NowUpgrade PHP to 8.3.37Runs 8.3.30 on 1 host, closes all 3 findings",
  );
  expect(rows[1]).toHaveTextContent("CVE-2026-1, exploited in the wild");
  // Since the finding of an earlier version, not since the newest one.
  expect(rows[1]).toHaveTextContent("open 43 days");

  expect(rows[2]).toHaveTextContent("SoonUpgrade Java");
  expect(rows[2]).toHaveTextContent("CVE-2026-2, high severity");
});

test("says what to do for several versions, libraries and no upgrade", () => {
  show({
    products: [
      product({
        running: [
          running({
            version: "8.4.1",
            hosts: 2,
            upgrade: upgrade({ version: "8.4.9" }),
          }),
          running({ version: "8.3.30", hosts: 0, upgrade: upgrade() }),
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
      product({
        id: "own",
        name: "paradroid",
        origin: "image",
        running: [
          running({
            version: "0.1.23",
            upgrade: upgrade({ version: "0.1.25" }),
          }),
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
  expect(row("PHP")).toHaveTextContent(
    "Upgrade PHP to 8.4.9Runs 8.4.1 on 2 hosts, closes the finding",
  );
  expect(row("PHP")).toHaveTextContent(
    "Upgrade PHP to 8.3.37Runs 8.3.30, closes the finding",
  );
  expect(row("PHP")).not.toHaveTextContent("8.2.1");
  expect(row("Lib")).toHaveTextContent(
    "Update zlib in LibRuns 8.3.30 on 1 host",
  );
  expect(row("paradroid")).toHaveTextContent(
    "Deploy paradroid 0.1.25Runs 0.1.23 on 1 host, closes the finding",
  );
  expect(row("None")).toHaveTextContent(
    "No upgrade known yet for NoneNo release with the fix known",
  );
  expect(row("New")).toHaveTextContent("The running version is being checked");
  expectHead("5 actions needed", "All of them now");
});

test.each<[string, Partial<Overview>, string, string]>([
  [
    "an upgrade",
    { products: [product()] },
    "Upgrade PHP to 8.3.37 CVE-2026-1",
    "/v/CVE-2026-1",
  ],
  [
    "several upgrades",
    {
      products: [
        product({
          running: [
            running({ version: "8.4.1", upgrade: upgrade() }),
            running({ version: "8.3.30", upgrade: upgrade() }),
          ],
        }),
      ],
    },
    "Upgrade PHP to 8.3.37 CVE-2026-1",
    "/v/CVE-2026-1",
  ],
  [
    "a shield",
    { products: [exposed()] },
    "Take Bazarr offline or shield it CVE-2026-7",
    "/v/CVE-2026-7",
  ],
  [
    "a listing",
    { products: [], network: network({ listings: [listing()] }) },
    "Check the host behind 198.51.100.80",
    "/network",
  ],
])("the row of %s is one link", (_, over, name, href) => {
  show(over);
  const [li] = rowsOf("Needs action");
  // The anchor of a .go row spans it, whatever is clicked.
  expect(li).toHaveClass("go");
  const link = within(li).getByRole("link");
  expect(link).toHaveClass("go-link");
  expect(link).toHaveAccessibleName(name);
  expect(link).toHaveAttribute("href", href);
  fireEvent.click(link);
  expect(window.location.pathname).toBe(href);
  window.history.replaceState(null, "", "/");
});

test("names a vulnerability nobody described once", () => {
  const p = exposed();
  show({ products: [{ ...p, shield: { ...p.shield!, summary: "" } }] });
  const [li] = rowsOf("Needs action");
  expect(li.querySelector(".act-why")!.textContent).toBe(
    "CVE-2026-7public exploit, critical severity",
  );
  expect(within(li).getByRole("link")).toHaveAccessibleName(
    "Take Bazarr offline or shield it CVE-2026-7",
  );
});

test("says when nothing is due now", () => {
  const { unmount } = show({ products: [soonProduct("Java")] });
  expectHead("1 action needed", "It can wait a little");
  unmount();
  show({ products: [soonProduct("Java"), soonProduct("Boot")] });
  expectHead("2 actions needed", "None of them now");
});

test("what has no fix but an exploit is to be taken offline", () => {
  show({ products: [exposed()] });
  expectHead("1 action needed", "It cannot wait");
  const [row] = rowsOf("Needs action");
  expect(row).toHaveTextContent(
    "No fixTake Bazarr offline or shield itRuns 1.6.2 on 1 host. No release fixes it yet: only in prerelease 1.6.3-beta.11",
  );
  expect(row).toHaveTextContent("CVE-2026-7, public exploit, critical");
  expect(rowsOf("Software")[0]).toHaveTextContent("1needs action nowBazarr");
});

test("what is exploited in a component asks whether the product uses it", () => {
  const p = exposed();
  show({
    products: [
      {
        ...p,
        shield: { ...p.shield!, nofixReason: "unknown", component: "openssh" },
      },
    ],
  });
  expectHead("1 action needed", "It cannot wait");
  const [row] = rowsOf("Needs action");
  expect(row).toHaveTextContent(
    "No fixCheck whether Bazarr uses opensshRuns 1.6.2 on 1 host. No release fixes it yet",
  );
  expect(row).not.toHaveTextContent("offline");
});

test.each<[string, Partial<NewestFinding>, string]>([
  ["none is known", { nofixReason: "unknown" }, "No release fixes it yet"],
  [
    "it has no image",
    { nofixReason: "noimage", nofixRelease: "1.6.5" },
    "No release fixes it yet: fixed in 1.6.5, no image yet",
  ],
])("a shield row says when %s", (_, over, want) => {
  const p = exposed();
  const { container } = show({
    products: [{ ...p, shield: { ...p.shield!, ...over } }],
  });
  expect(container.querySelector(".act-do .l2")!.textContent).toBe(
    `Runs 1.6.2 on 1 host. ${want}`,
  );
});

test("says when nobody verified that a finding affects the version", () => {
  show({
    products: [
      product({ due: found({ verdict: "unknown", triggers: [] }) }),
      soonProduct("Java"),
    ],
  });
  expect(row("PHP")).toHaveTextContent("CVE-2026-1, unverified");
  expect(row("Java")).not.toHaveTextContent("unverified");
});

test.each(["kev", "exploit", "compromised"])(
  "an unverified finding without a fix waits and is not called unexploited: %s",
  (trigger) => {
    const p = bazarr();
    const due: NewestFinding = {
      ...p.newest!,
      verdict: "unknown",
      triggers: ["critical", trigger],
    };
    show({
      products: [
        bazarr({ id: "other", name: "Other" }),
        { ...p, due },
        product({ due: null }),
      ],
    });
    expect(screen.queryByText(/offline/)).toBeNull();
    expect(rowsOf("Software").map((r) => r.textContent)).toEqual([
      "1waits for a fix, exploit known, unverifiedBazarr",
      "1waits for a fix, no exploit knownOther",
      "1clearAll software",
    ]);
    const cell = region("Software").getByRole("link", {
      name: "Bazarr: waits for a fix, exploit known, unverified",
    });
    expect(cell.querySelector(".sq")).toHaveClass("sq-nofix");
  },
);

test("a shield row for a version just replaced says it is being checked", () => {
  show({ products: [exposed({ running: [running({ pending: true })] })] });
  expect(rowsOf("Needs action")[0]).toHaveTextContent(
    "The running version is being checked",
  );
});

test("a product can have an upgrade and need a shield", () => {
  show({ products: [{ ...soonProduct("Java"), shield: exposed().shield }] });
  expectHead("2 actions needed", "1 of them now");
  const rows = rowsOf("Needs action");
  expect(rows[0]).toHaveTextContent("Take Java offline or shield it");
  expect(rows[1]).toHaveTextContent("Upgrade Java to 8.3.37");
  // It stands once, under the more urgent of the two.
  expect(region("Software").getByText("1 product")).toBeInTheDocument();
  expect(rowsOf("Software")).toHaveLength(1);
  expect(rowsOf("Software")[0]).toHaveTextContent("needs action now");
});

test("what is muted needs no action", () => {
  show({
    products: [
      product({ due: null }),
      // The upgrade is as urgent as the muted finding.
      product({
        id: "partly",
        name: "Partly",
        due: found({ vulnId: "CVE-2026-3", level: "soon" }),
      }),
    ],
  });
  const rows = rowsOf("Needs action");
  expect(rows).toHaveLength(1);
  expect(rows[0]).toHaveTextContent("SoonUpgrade Partly to 8.3.37");
  expect(rows[0]).toHaveTextContent("CVE-2026-3");
  expect(
    region("Software").getByRole("link", { name: "PHP: clear" }),
  ).toBeInTheDocument();
});

test("a critical without a fix or an exploit waits and asks for nothing", () => {
  show({ products: [product(), bazarr()] });
  expectHead("1 action needed", "It cannot wait");
  expect(rowsOf("Needs action")).toHaveLength(1);
  expect(rowsOf("Software").map((r) => r.textContent)).toEqual([
    "1needs action nowPHP",
    "1waits for a fix, no exploit knownBazarr",
  ]);
  expect(
    region("Software").getByRole("link", {
      name: "Bazarr: waits for a fix, no exploit known",
    }),
  ).toBeInTheDocument();
});

test("the software stands in a row and a square per standing", () => {
  const watch = (name: string) =>
    quiet(name, { newest: found({ level: "watch" }), level: "watch" });
  show({
    products: [
      quiet("Redis"),
      watch("Loki"),
      watch("Caddy"),
      bazarr(),
      soonProduct("Java"),
      soonProduct("Boot"),
      product(),
      quiet("Immich", { baselined: false }),
      quiet("Radarr", { scan: scanNpmError }),
    ],
  });
  const software = region("Software");
  expect(software.getByText("9 products")).toBeInTheDocument();
  expect(rowsOf("Software").map((r) => r.textContent)).toEqual([
    "1needs action nowPHP",
    "2need action soonJava, Boot",
    "1waits for a fix, no exploit knownBazarr",
    "2to watchLoki, Caddy",
    "3clearAll software",
  ]);
  expect(software.getByRole("link", { name: "All software" })).toHaveAttribute(
    "href",
    "/software",
  );
  expect(software.getByRole("link", { name: "Loki" })).toHaveAttribute(
    "href",
    "/p/loki",
  );
  const cell = software.getByRole("link", { name: "PHP: needs action now" });
  expect(cell).toHaveAttribute("href", "/p/php");
  expect(cell).toHaveAttribute("title", "PHP: needs action now");
  expect(
    software.getByRole("link", { name: "Redis: clear" }),
  ).toBeInTheDocument();
  // Not called clear before everything was looked at.
  expect(
    software.getByRole("link", { name: "Immich: nothing found so far" }),
  ).toBeInTheDocument();
  expect(software.getByText(/are not fully checked yet/).textContent).toBe(
    "2 are not fully checked yet: Immich, Radarr",
  );
});

test("nothing is said of checks when all are done", () => {
  show();
  expect(screen.queryByText(/not fully checked/)).toBeNull();
});

test("an empty watchlist says so", () => {
  show({ products: [] });
  expect(
    region("Software").getByText("Nothing on the watchlist."),
  ).toBeInTheDocument();
});

test.each<[WatchedRow["standing"][], string]>([
  [["clean", "clean"], "None is listed on a threat feed"],
  [["listed", "clean", "clean"], "1 is listed on a threat feed, 2 are clean"],
  [["listed", "listed"], "2 are listed on a threat feed"],
  [
    ["listed", "muted", "unchecked", "clean"],
    "1 is listed on a threat feed, 1 is listed but muted, 1 is not checked yet, 1 is clean",
  ],
  [
    ["unchecked", "unchecked", "clean"],
    "None is listed on a threat feed, 2 are not checked yet",
  ],
  [["unchecked"], "None is checked yet"],
])("the network verdict for %j", (standings, want) => {
  show({
    network: network({ watched: standings.map((s, i) => entry(i + 1, s)) }),
  });
  expect(region("Network").getByText(want)).toBeInTheDocument();
});

test("every watched address has a row and a square with its standing", () => {
  show({
    network: network({
      watched: [
        entry(1, "listed"),
        entry(2, "listed"),
        entry(3, "muted"),
        entry(4, "unchecked"),
        entry(5),
      ],
      ended: [
        listing({
          subject: "2001:db8:40::/48",
          firstSeen: hoursAgo(24 * 12 + 1),
          resolvedAt: hoursAgo(24 * 9 + 1),
        }),
        listing({ id: 3, resolvedAt: hoursAgo(24 * 20) }),
      ],
    }),
  });
  const net = region("Network");
  expect(net.getByText("5 addresses and domains")).toBeInTheDocument();
  expect(rowsOf("Network").map((r) => r.textContent)).toEqual([
    "203.0.113.1on 1 feed",
    "203.0.113.2on 2 feeds",
    "203.0.113.3muted",
    "203.0.113.4not checked yet",
    "203.0.113.5clean",
  ]);
  expect(
    net.getByRole("link", { name: "203.0.113.2: on 2 feeds" }),
  ).toHaveAttribute("href", "/network");
  expect(net.getByText(/^Feeds read/).textContent).toBe(
    "Feeds read 2 h ago. The last listing ended 9 days ago: 2001:db8:40::/48, 3 days on 2 feeds.",
  );
});

const ips = (container: HTMLElement) =>
  [...container.querySelectorAll(".addr-ips > li")].map((li) => li.textContent);

test("a domain shows its addresses, and of each what its line does not say", () => {
  const { container, unmount } = show({
    network: network({
      watched: [
        domain(
          [
            leadsTo("198.51.100.7", "listed"),
            leadsTo("203.0.113.10"),
            leadsTo("2001:db8::1", "muted"),
            leadsTo("2001:db8::2", "unchecked"),
          ],
          "listed",
        ),
        entry(2),
      ],
    }),
  });
  expect(ips(container)).toEqual([
    "198.51.100.7on 2 feeds",
    "203.0.113.10",
    "2001:db8::1muted",
    "2001:db8::2not checked yet",
  ]);
  expect(container.querySelectorAll(".addr-ips")).toHaveLength(1);
  expect(region("Network").getByText("on 2 feeds")).toHaveClass("bad-t");
  expect(region("Network").getByText("muted")).not.toHaveClass("bad-t");
  unmount();

  const never = show({
    network: network({
      watched: [domain([leadsTo("203.0.113.10", "unchecked")], "unchecked")],
    }),
  }).container;
  expect(ips(never)).toEqual(["203.0.113.10"]);
});

test("a domain that leads nowhere yet stands by its name", () => {
  const { container } = show({
    network: network({ watched: [domain([], "unchecked")] }),
  });
  expect(rowsOf("Network").map((r) => r.textContent)).toEqual([
    "www.example.orgnot checked yet",
  ]);
  expect(container.querySelector(".addr-ips")).toBeNull();
});

test("many addresses are cut short, a listed one never behind a clean one", () => {
  const many = [1, 2, 3, 4, 5, 6, 7].map((n) =>
    leadsTo(`203.0.113.${n}`, n === 7 ? "listed" : "clean"),
  );
  const { container, unmount } = show({
    network: network({ watched: [domain(many, "listed")] }),
  });
  expect(ips(container)).toEqual([
    "203.0.113.1",
    "203.0.113.2",
    "203.0.113.3",
    "203.0.113.7on 2 feeds",
    "and 3 more",
  ]);
  expect(
    region("Network").getByRole("link", { name: "and 3 more" }),
  ).toHaveAttribute("href", "/network");
  unmount();
  // Five need no more lines than four and the rest.
  const five = show({
    network: network({ watched: [domain(many.slice(0, 5))] }),
  }).container;
  expect(ips(five)).toHaveLength(5);
  expect(screen.queryByText(/ more$/)).toBeNull();
});

const v4s = (n: number, standing?: WatchedRow["standing"]) =>
  Array.from({ length: n }, (_, i) => leadsTo(`203.0.113.${i + 1}`, standing));
const v6s = (n: number, standing?: WatchedRow["standing"]) =>
  Array.from({ length: n }, (_, i) => leadsTo(`2001:db8::${i + 1}`, standing));

test.each<[string, WatchedAddress[], string[]]>([
  [
    "many IPv4 and some IPv6",
    [...v4s(6), ...v6s(2)],
    ["203.0.113.1", "203.0.113.2", "203.0.113.3", "2001:db8::1", "and 4 more"],
  ],
  [
    "a listed IPv6 behind a clean one",
    [...v4s(6), leadsTo("2001:db8::1"), leadsTo("2001:db8::2", "listed")],
    [
      "203.0.113.1",
      "203.0.113.2",
      "203.0.113.3",
      "2001:db8::2on 2 feeds",
      "and 4 more",
    ],
  ],
  [
    "a clean IPv6 behind listed IPv4",
    [...v4s(4, "listed"), ...v6s(2)],
    [
      "203.0.113.1on 2 feeds",
      "203.0.113.2on 2 feeds",
      "203.0.113.3on 2 feeds",
      "203.0.113.4on 2 feeds",
      "and 2 more",
    ],
  ],
  [
    "a listed IPv6 behind listed IPv4",
    [...v4s(5, "listed"), ...v6s(1, "listed")],
    [
      "203.0.113.1on 2 feeds",
      "203.0.113.2on 2 feeds",
      "203.0.113.3on 2 feeds",
      "2001:db8::1on 2 feeds",
      "and 2 more",
    ],
  ],
  [
    "only IPv4",
    v4s(6),
    ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "and 2 more"],
  ],
  [
    "only IPv6",
    v6s(6),
    ["2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "and 2 more"],
  ],
  [
    "five, which need no cut",
    [...v4s(4), ...v6s(1)],
    ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "2001:db8::1"],
  ],
])("the cut shows both families: %s", (_, addresses, want) => {
  const listed = addresses.some((a) => a.standing === "listed");
  const { container } = show({
    network: network({
      watched: [domain(addresses, listed ? "listed" : "clean")],
    }),
  });
  expect(ips(container)).toEqual(want);
});

test("the placeholder has a line per address, at any width", () => {
  show({
    network: network({
      watched: [
        domain([leadsTo("203.0.113.10"), leadsTo("2001:db8::1")]),
        entry(2),
      ],
    }),
  }).unmount();
  const width = vi
    .spyOn(document.documentElement, "clientWidth", "get")
    .mockReturnValue(390);
  const { container } = show({}, { data: undefined });
  expect(
    [...container.querySelectorAll(".addr > li")].map(
      (li) => li.querySelectorAll(".addr-ips .skeleton").length,
    ),
  ).toEqual([2, 0]);
  width.mockRestore();
});

test("the network says when no feed was read", () => {
  show({ network: network({ lastChecked: null }) });
  expect(region("Network").getByText("No feed read yet.")).toBeInTheDocument();
});

test("offers to add an address when none is watched", () => {
  show({ network: network({ watched: [], lastChecked: null }) });
  const net = region("Network");
  expect(net.getByText(/No address is watched yet/)).toBeInTheDocument();
  expect(net.getByRole("link", { name: "Add an address" })).toHaveAttribute(
    "href",
    "/network",
  );
});

const change = (
  kind: string,
  text: string,
  over: Partial<ActivityRow> = {},
): ActivityRow => ({
  at: hoursAgo(24 * 3),
  kind,
  productId: "",
  vulnId: "",
  text,
  ...over,
});

test("what changed links the product, the vulnerability and the address", () => {
  const php = { productId: "php", vulnId: "CVE-2026-1" };
  show({
    activity: [
      change("finding-new", "CVE-2026-1 affects php 8.3.30 (now)", {
        ...php,
        at: new Date().toISOString(),
      }),
      change("finding-resolved", "CVE-2026-1 no longer affects a/php/b 1", php),
      change("kev", "CVE-2026-4 is listed in CISA KEV", {
        vulnId: "CVE-2026-4",
      }),
      change("listing-new", "203.0.113.7 listed on blocklist_de"),
      change("release", "Gone 1.2 released", { productId: "gone" }),
      change("source-error", "too old", { at: hoursAgo(24 * 31) }),
    ],
  });
  const rows = rowsOf("What changed");
  expect(rows).toHaveLength(5);
  expect(rows[0]).toHaveTextContent(/^Today \d\d:\d\dCVE-2026-1 affects php/);
  expect(within(rows[0]).getByRole("link", { name: "php" })).toHaveAttribute(
    "href",
    "/p/php",
  );
  expect(
    within(rows[0]).getByRole("link", { name: "CVE-2026-1" }),
  ).toHaveAttribute("href", "/v/CVE-2026-1");
  // A path that holds the name is not the product.
  expect(rows[1]).toHaveTextContent(
    /^\d+ [A-Z][a-z]{2}PHP: CVE-2026-1 no longer affects a\/php\/b 1$/,
  );
  expect(rows[1].querySelector(".dot-ok")).not.toBeNull();
  expect(
    within(rows[2]).getByRole("link", { name: "CVE-2026-4" }),
  ).toHaveAttribute("href", "/v/CVE-2026-4");
  expect(rows[2].querySelector(".dot-bad")).not.toBeNull();
  expect(rows[3]).toHaveTextContent("203.0.113.7 listed on blocklist.de");
  expect(
    within(rows[3]).getByRole("link", { name: "203.0.113.7" }),
  ).toHaveAttribute("href", "/network");
  expect(rows[4]).toHaveTextContent("Gone 1.2 released");
  expect(within(rows[4]).queryByRole("link")).toBeNull();
});

test("what changed shows the newest rows, or that there are none", () => {
  const { unmount } = show({
    activity: Array.from({ length: 12 }, (_, i) =>
      change("release", `PHP 8.3.${i} released`, { productId: "php" }),
    ),
  });
  const rows = rowsOf("What changed");
  expect(rows).toHaveLength(8);
  expect(rows[0]).toHaveTextContent("PHP 8.3.0 released");
  unmount();
  show({ activity: [] });
  expect(
    region("What changed").getByText("Nothing changed in the last 30 days."),
  ).toBeInTheDocument();
});

test.each<[string, Partial<Overview>]>([
  ["a product", { products: [quiet("PHP", { baselined: false })] }],
  [
    "an address",
    { products: [product(clear)], network: network({ unchecked: 1 }) },
  ],
])("no all-clear while %s is not checked", (_, over) => {
  show(over);
  expectHead("Nothing found so far", "Not everything is checked yet");
  expect(
    region("Needs action").getByText(/What the open checks find/),
  ).toBeInTheDocument();
  expect(screen.queryByText(/Nothing to install/)).toBeNull();
});

test("nothing found and everything checked is an all-clear", () => {
  show({ products: [product(clear)] });
  expectHead("No action needed", null);
  expect(
    region("Needs action").getByText(/Nothing to install/),
  ).toBeInTheDocument();
});

const tiles = () => region("Key figures").getAllByRole("group");
const tile = (label: string) =>
  within(screen.getByRole("group", { name: label }));
const tileText = (label: string) =>
  [".fig-v", ".fig-d"].map(
    (s) =>
      screen.getByRole("group", { name: label }).querySelector(s)!.textContent,
  );

test("six key figures, fewer on a narrower screen", () => {
  show({ products: [product(), quiet("Redis")] });
  expect(tiles().map((t) => t.className)).toEqual([
    "fig",
    "fig",
    "fig fig-tablet",
    "fig fig-tablet",
    "fig fig-desktop",
    "fig fig-desktop",
  ]);
  expect(tileText("Hosts reporting")).toEqual([
    "4 of 4",
    "2 products, 61 containers",
  ]);
  expect(tileText("Open findings")).toEqual(["3", "+2 vs. a week ago"]);
  expect(tileText("Oldest action")).toEqual([
    "43days",
    "PHP, upgrade to 8.3.37",
  ]);
  expect(tileText("Closed, last 30 days")).toEqual([
    "3",
    "3 days open in the median",
  ]);
  expect(tileText("Addresses watched")).toEqual(["2", "none listed"]);
  expect(tileText("Sources working")).toEqual(["1 of 1", "feeds read 2 h ago"]);
  // Between the actions and how everything stands.
  const row = screen.getByRole("region", { name: "Key figures" });
  expect(row.previousElementSibling).toBe(
    screen.getByRole("region", { name: "Needs action" }),
  );
  expect(row.nextElementSibling).toHaveClass("brief");
});

test("a day nobody counted leaves no mark on the line", () => {
  const open = [...Array<null>(27).fill(null), 5, null, 7];
  const { unmount } = show({ figures: figures({ open }) });
  expect(tileText("Open findings")).toEqual(["7", "no count from a week ago"]);
  const line = tile("Open findings").getByRole("img", {
    name: "Open findings per day, last 30 days",
  });
  expect(line.querySelector("polyline")).toHaveAttribute(
    "points",
    "74.8,16 80,4",
  );
  expect(line.querySelector("circle")).toHaveAttribute("cy", "4");
  unmount();
  // A single day is no course.
  show({ figures: figures({ open: [...Array<null>(29).fill(null), 7] }) });
  expect(tile("Open findings").queryByRole("img")).toBeNull();
});

test.each<[string, number, string]>([
  ["fewer", 9, "−6 vs. a week ago"],
  ["as many", 3, "as many as a week ago"],
])("the open findings say when they are %s", (_, then, want) => {
  const open = [...Array<number>(23).fill(then), ...Array<number>(7).fill(3)];
  show({ figures: figures({ open }) });
  expect(tileText("Open findings")).toEqual(["3", want]);
});

test.each<[string, Partial<Overview>, [string, string]]>([
  [
    "a shield",
    { products: [exposed()], exposure: {} },
    ["1day", "Bazarr, take offline or shield"],
  ],
  [
    "a listing",
    { products: [], network: network({ listings: [listing()] }) },
    ["2days", "198.51.100.80, check the host"],
  ],
  [
    "a library",
    {
      exposure: {},
      products: [
        product({
          due: found({ firstSeen: hoursAgo(5.5) }),
          running: [
            running({
              upgrade: upgrade({ version: "", components: ["zlib", "xz"] }),
            }),
          ],
        }),
      ],
    },
    ["5h", "PHP, update zlib and 1 more"],
  ],
  [
    "one without an upgrade",
    {
      exposure: {},
      products: [
        product({
          due: found({ firstSeen: hoursAgo(0.3) }),
          running: [running()],
        }),
      ],
    },
    ["<1h", "PHP, no upgrade known yet"],
  ],
  [
    "the oldest of several",
    {
      exposure: {},
      products: [
        product(),
        product({
          id: "java",
          name: "Java",
          due: found({ level: "soon", firstSeen: hoursAgo(24 * 9 + 1) }),
        }),
      ],
    },
    ["9days", "Java, upgrade to 8.3.37"],
  ],
])("the oldest action is %s", (_, over, want) => {
  show(over);
  expect(tileText("Oldest action")).toEqual(want);
});

test.each<[WatchedRow["standing"][], string]>([
  [[], "none added yet"],
  [["unchecked", "unchecked"], "none checked yet"],
  [["unchecked", "clean"], "none listed, 1 not checked"],
  [["listed", "muted", "clean"], "1 listed, 1 listed but muted"],
  [["muted", "unchecked"], "1 listed but muted, 1 not checked"],
])("the addresses' tile for %j", (standings, want) => {
  show({
    network: network({ watched: standings.map((s, i) => entry(i + 1, s)) }),
  });
  expect(tileText("Addresses watched")).toEqual([
    String(standings.length),
    want,
  ]);
});

test("the key figures say what is not known and what is not there", () => {
  show({
    products: [product(clear)],
    sources: [],
    network: network({ lastChecked: null }),
    figures: {
      hosts: { total: 0, reporting: 0, containers: 0 },
      open: Array<number>(30).fill(0),
      closed: Array<number>(30).fill(0),
      closedMedianHours: null,
    },
  });
  expect(tileText("Hosts reporting")).toEqual(["—", "no host added yet"]);
  expect(tileText("Open findings")).toEqual(["0", "as many as a week ago"]);
  expect(tileText("Oldest action")).toEqual(["—", "nothing to do"]);
  expect(tileText("Closed, last 30 days")).toEqual(["0", "none closed"]);
  expect(tileText("Sources working")).toEqual(["—", "no feed read yet"]);
});

test("the key figures name what fails", () => {
  const o = overview();
  show({
    sources: [...o.sources, { ...o.sources[0], source: "nvd", healthy: false }],
    figures: figures({ hosts: { total: 1, reporting: 0, containers: 1 } }),
  });
  expect(tileText("Sources working")[0]).toBe("1 of 2");
  expect(tileText("Hosts reporting")).toEqual([
    "0 of 1",
    "1 product, 1 container",
  ]);
});

test("the key figures wait with their names and no figure", () => {
  const { container } = show({}, { data: undefined });
  const figs = [...container.querySelectorAll(".figs > .fig")];
  expect(figs.map((f) => f.querySelector(".fig-l")!.textContent)).toEqual([
    "Hosts reporting",
    "Open findings",
    "Oldest action",
    "Closed, last 30 days",
    "Addresses watched",
    "Sources working",
  ]);
  for (const f of figs)
    for (const part of [".fig-v", ".fig-d"]) {
      expect(f.querySelector(part)!.textContent).toBe("");
      expect(f.querySelector(`${part} .skeleton`)).not.toBeNull();
    }
  expect(container.querySelector(".fig-spark")).toBeNull();
});

test("the placeholder has the page's parts and claims nothing", () => {
  const { container } = show({}, { data: undefined });
  for (const part of [".actions", ".stand", ".addr", ".changes"])
    expect(container.querySelector(`${part} .skeleton`)).not.toBeNull();
  expect(container.querySelector(".go, a")).toBeNull();
  expect(screen.queryByText(/clean|clear|Nothing/)).toBeNull();
  expect(
    screen.getByRole("heading", { level: 1, name: "Overview" }),
  ).toBeInTheDocument();
});

const measuresKey = "radar.overview";

const bones = (container: HTMLElement) =>
  [".actions > li", ".cells > .sq", ".stand > li", ".addr > li"]
    .concat(".stand-note", ".changes > li", ".actions-none")
    .map((s) => container.querySelectorAll(s).length);

// 24 squares are the products', 8 the addresses'.
const defaultBones = [3, 24 + 8, 5, 8, 1, 8, 0];

test("the placeholder has the rows and heights of the last visit", () => {
  const rect = vi
    .spyOn(Element.prototype, "getBoundingClientRect")
    .mockReturnValue(new DOMRect(0, 0, 100, 61.5));
  show({
    products: [product(), quiet("Immich", { baselined: false })],
    activity: [change("kev", "one"), change("kev", "two")],
  }).unmount();
  const { container, unmount } = show({}, { data: undefined });
  expect(bones(container)).toEqual([1, 2 + 2, 2, 2, 2, 2, 0]);
  for (const part of [".title", ".lead", ".actions > li", ".figs"].concat([
    ".stand > li",
    ".changes > li",
  ]))
    expect(container.querySelector(part)).toHaveStyle({ height: "61.5px" });
  unmount();

  // At another width the text wraps elsewhere: only the numbers hold.
  const width = vi
    .spyOn(document.documentElement, "clientWidth", "get")
    .mockReturnValue(390);
  const narrow = show({}, { data: undefined }).container;
  expect(bones(narrow)).toEqual([1, 2 + 2, 2, 2, 2, 2, 0]);
  expect(narrow.querySelector(".actions > li")).not.toHaveAttribute("style");
  width.mockRestore();
  rect.mockRestore();
});

test("the placeholder keeps the shape of a visit with nothing to show", () => {
  show({
    products: [],
    activity: [],
    network: network({ watched: [] }),
  }).unmount();
  const { container } = show({}, { data: undefined });
  expect(bones(container)).toEqual([0, 0, 0, 0, 0, 0, 1]);
  expect(container.querySelector(".title .skeleton")).not.toBeNull();
  expect(container.querySelector(".lead")).toBeNull();
  expect(container.querySelectorAll(".state .skeleton")).toHaveLength(2);
  expect(container.querySelector(".empty .skeleton")).not.toBeNull();
});

test("measures again when the text wraps anew", () => {
  let resized = () => {};
  const disconnect = vi.fn();
  vi.stubGlobal(
    "ResizeObserver",
    class {
      constructor(cb: () => void) {
        resized = cb;
      }
      observe() {}
      disconnect = disconnect;
    },
  );
  const { unmount } = show();
  localStorage.removeItem(measuresKey);
  resized();
  expect(localStorage.getItem(measuresKey)).toContain('"actions":[0]');
  unmount();
  expect(disconnect).toHaveBeenCalled();
  vi.unstubAllGlobals();
});

test.each([
  ["missing", null],
  ["no JSON", "{"],
  ["another shape", '{"actions":3}'],
  ["null", "null"],
])("the placeholder has its defaults when the measures are %s", (_, stored) => {
  if (stored !== null) localStorage.setItem(measuresKey, stored);
  const { container } = show({}, { data: undefined });
  expect(bones(container)).toEqual(defaultBones);
});

test("measures from before the headline was a title give the defaults", () => {
  show().unmount();
  const m = JSON.parse(localStorage.getItem(measuresKey)!);
  delete m.title;
  localStorage.setItem(measuresKey, JSON.stringify({ ...m, lead: 104 }));
  const { container } = show({}, { data: undefined });
  expect(bones(container)).toEqual(defaultBones);
});

test("a measure out of bounds gives the defaults", () => {
  show().unmount();
  const m = JSON.parse(localStorage.getItem(measuresKey)!);
  localStorage.setItem(measuresKey, JSON.stringify({ ...m, products: 1e9 }));
  const { container } = show({}, { data: undefined });
  expect(bones(container)).toEqual(defaultBones);
});

test("works without storage", () => {
  const denied = () => {
    throw new Error("denied");
  };
  const get = vi.spyOn(Storage.prototype, "getItem").mockImplementation(denied);
  const set = vi.spyOn(Storage.prototype, "setItem").mockImplementation(denied);
  const { container, unmount } = show({}, { data: undefined });
  expect(bones(container)).toEqual(defaultBones);
  unmount();
  show();
  expect(rowsOf("Needs action")).toHaveLength(1);
  get.mockRestore();
  set.mockRestore();
});

test("a failed reload stands above the data, with one heading", () => {
  const { container } = show({}, { error: new Error("boom") });
  // The note's distance to the header hangs on it being the first child.
  expect(
    container.querySelector(
      ".overview > .error-note:first-child + div > h1.title",
    ),
  ).toBe(screen.getByRole("heading", { level: 1 }));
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

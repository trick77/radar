import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { addEntry, deleteEntry, getNetwork } from "../api/client";
import type { EntryRow, ListingRow, NetworkRow } from "../api/types";
import { hoursAgo } from "../test/fixtures";
import { NetworkPage } from "./Network";

vi.mock("../api/client", () => ({
  addEntry: vi.fn(),
  deleteEntry: vi.fn(),
  getNetwork: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getNetworkMock = vi.mocked(getNetwork);
const addEntryMock = vi.mocked(addEntry);
const deleteEntryMock = vi.mocked(deleteEntry);

type Address = EntryRow["addresses"][number];

function addr(address: string, over: Partial<Address> = {}): Address {
  return {
    address,
    since: hoursAgo(48),
    drop: "",
    network: "",
    near: null,
    hood: "",
    ...over,
  };
}

function entry(over: Partial<EntryRow> = {}): EntryRow {
  const value = over.value ?? "198.51.100.7";
  return {
    id: 1,
    kind: "address",
    value,
    label: "",
    addresses: [addr(value)],
    earlier: [],
    error: "",
    lastChecked: hoursAgo(2.5),
    listings: [],
    past: [],
    cleanSince: null,
    ...over,
  };
}

// daysAgo is the day (2006-01-02, UTC) n days before today.
function daysAgo(n: number): string {
  return new Date(Date.now() - n * 24 * 3600 * 1000).toISOString().slice(0, 10);
}

function listing(over: Partial<ListingRow> = {}): ListingRow {
  return {
    id: 1,
    subject: "203.0.113.24",
    names: [],
    entryIds: [2],
    feeds: [
      {
        feed: "blocklist_de",
        detail: "",
        firstSeen: hoursAgo(24),
        lastSeen: hoursAgo(1),
        goneAt: null,
      },
    ],
    firstSeen: hoursAgo(24),
    lastSeen: hoursAgo(1),
    resolvedAt: null,
    muted: false,
    muteToken: "tok",
    network: null,
    ...over,
  };
}

function network(over: Partial<NetworkRow> = {}): NetworkRow {
  return {
    prefix: "198.51.100.0/22",
    asn: 64510,
    asName: "Example Broadband",
    listed: 0,
    own: 0,
    drop: "",
    entries: [1],
    first: "198.51.100.0",
    last: "198.51.103.255",
    size: 1024,
    cells: [],
    marks: [],
    trend: [],
    partial: false,
    inside: [],
    ...over,
  };
}

afterEach(() => {
  getNetworkMock.mockReset();
  addEntryMock.mockReset();
  deleteEntryMock.mockReset();
  vi.restoreAllMocks();
});

const rowOf = (text: string) => screen.getByText(text).closest("li")!;
// The count of a block: the sentence under the title has the sum of them.
const count = { selector: ".blk-count" };

test("an entry a row, with the blocks around it, the unchecked first", async () => {
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({ id: 3, value: "192.0.2.9", lastChecked: null, label: "backup" }),
      entry({ id: 1 }),
      entry({
        id: 2,
        kind: "domain",
        value: "example.net",
        error: "no such host",
        addresses: [
          addr("198.51.100.80"),
          addr("2001:db8::1", { drop: "SBL9" }),
        ],
        earlier: [
          {
            address: "198.51.100.81",
            from: "2026-11-01T10:00:00Z",
            until: "2026-12-01T10:00:00Z",
          },
        ],
      }),
    ],
    networks: [
      network({ entries: [1, 2] }),
      network({ prefix: "2001:db8::/32", asName: "Example Six", entries: [2] }),
    ],
  });
  render(<NetworkPage />);
  expect(
    await screen.findByText(/^1 not checked yet, 2 clean/),
  ).toHaveTextContent("1 not checked yet, 2 clean, checked 2 h ago");
  expect(screen.getAllByRole("listitem")).toEqual([
    rowOf("192.0.2.9"),
    rowOf("198.51.100.7"),
    rowOf("example.net"),
  ]);

  expect(rowOf("198.51.100.7")).toHaveTextContent(
    /198\.51\.100\.0\/22\s*Example Broadband, AS64510\s*None listed/,
  );

  // The domain leads into both networks.
  const domain = rowOf("example.net");
  for (const text of [
    "198.51.100.0/22",
    "2001:db8::/32",
    "Example Six, AS64510",
    "198.51.100.80",
    "2001:db8::1",
    "on Spamhaus DROP (SBL9)",
  ])
    expect(within(domain).getByText(text)).toBeInTheDocument();
  expect(domain).toHaveTextContent("no such host");
  expect(domain).not.toHaveTextContent("198.51.100.81");

  expect(rowOf("192.0.2.9")).toHaveTextContent("backup");
  expect(rowOf("192.0.2.9")).toHaveTextContent("Not checked yet");
  expect(rowOf("192.0.2.9")).toHaveTextContent("No announced network known");
});

test("the hub's order holds among the listed and among the clean", async () => {
  const listed = (id: number, value: string) =>
    entry({
      id,
      value,
      listings: [listing({ id, subject: value, entryIds: [id] })],
    });
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({ id: 1, value: "198.51.100.7" }),
      listed(9, "203.0.113.0/24"),
      entry({ id: 8, value: "203.0.113.200" }),
      listed(2, "2001:db8::1"),
      entry({ id: 3, value: "2001:db8:41::/48" }),
      entry({
        id: 4,
        value: "example.net",
        kind: "domain",
        addresses: [addr("198.51.100.80")],
      }),
    ],
    networks: [],
  });
  const { container } = render(<NetworkPage />);
  await screen.findByText("example.net");
  expect(
    [...container.querySelectorAll(".net-value")].map((e) => e.textContent),
  ).toEqual([
    "203.0.113.0/24",
    "2001:db8::1",
    "198.51.100.7",
    "203.0.113.200",
    "2001:db8:41::/48",
    "example.net",
  ]);
});

// Other people's addresses in the provider's network are no finding of ours.
test("listed neighbours and a DROP entry leave an address clean", async () => {
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({
        addresses: [addr("198.51.100.7", { drop: "SBL123" })],
      }),
    ],
    networks: [network({ listed: 31, own: 2, drop: "SBL123" })],
  });
  const { container } = render(<NetworkPage />);
  expect(await screen.findByText(/^Clean/)).toBeInTheDocument();
  expect(screen.getByText("31 listed", count)).toBeInTheDocument();
  expect(
    screen.getByText("3.0 % of 1,024 addresses, 2 yours"),
  ).toBeInTheDocument();
  // Once, although network and address are both on it.
  expect(screen.getByText("on Spamhaus DROP (SBL123)")).toBeInTheDocument();
  expect(screen.queryByText("Act now")).toBeNull();
  expect(container.querySelector(".do, .pill, .bad-t")).toBeNull();
});

test("a block no feed was read for is not called free of listings", async () => {
  getNetworkMock.mockResolvedValue({
    entries: [entry({ lastChecked: null })],
    networks: [network({ listed: null })],
  });
  render(<NetworkPage />);
  expect(await screen.findByText("198.51.100.0/22")).toBeInTheDocument();
  expect(screen.getAllByText("Not checked yet")).toHaveLength(2);
  expect(screen.queryByText("None listed")).toBeNull();
});

test("a domain that leads nowhere is not clean", async () => {
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({
        kind: "domain",
        value: "gone.example.net",
        addresses: [],
        error: "no such host",
      }),
    ],
    networks: [],
  });
  render(<NetworkPage />);
  expect(await screen.findByText("no such host")).toBeInTheDocument();
  expect(screen.getByText("1 not checked yet")).toBeInTheDocument();
  expect(screen.queryByText(/clean/i)).toBeNull();
});

test("a listed entry comes first and says where it is listed", async () => {
  const shared = listing({ entryIds: [2, 4] });
  const muted = listing({
    id: 2,
    subject: "203.0.113.207",
    entryIds: [2, 5],
    muted: true,
  });
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({ id: 1 }),
      entry({
        id: 2,
        kind: "subnet",
        value: "203.0.113.0/24",
        listings: [shared, muted],
      }),
      entry({ id: 4, value: "203.0.113.24", listings: [shared] }),
      entry({ id: 5, value: "203.0.113.207", listings: [muted] }),
    ],
    networks: [],
  });
  render(<NetworkPage />);
  expect(
    await screen.findByText(
      /^2 of 4 on threat feeds, 1 listed, muted, 1 clean/,
    ),
  ).toHaveClass("bad-t");
  const [subnet, own, clean, quiet] = screen.getAllByRole("listitem");
  expect(subnet).toHaveTextContent("203.0.113.0/24");
  expect(within(subnet).getAllByText("Act now")[0]).toHaveClass("do-now");
  expect(subnet).toHaveTextContent("203.0.113.24 on 1 feed: blocklist.de");
  expect(subnet).toHaveTextContent("203.0.113.207 on 1 feed: blocklist.de");

  // An address is its own listing: named once.
  expect(within(own).getAllByText("203.0.113.24")).toHaveLength(1);
  expect(own).toHaveTextContent("on 1 feed: blocklist.de");
  expect(clean).toHaveTextContent("198.51.100.7");
  expect(within(quiet).getByText("Act now")).not.toHaveClass("do-now");
  expect(
    within(own).getByRole("link", { name: "Mute 203.0.113.24" }),
  ).toHaveAttribute("href", "/m/tok");
  expect(
    within(quiet).getByRole("link", { name: "Unmute 203.0.113.207" }),
  ).toHaveAttribute("href", "/m/tok");
});

// A block cut into 64 parts with feed entries in some of them.
function cellsWith(counts: Record<number, number>): number[] {
  const cells = new Array<number>(64).fill(0);
  for (const [i, n] of Object.entries(counts)) cells[Number(i)] = n;
  return cells;
}

test("a block says how its count moved since the day chosen", async () => {
  const prefix = "203.0.112.0/20";
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({
        value: "203.0.118.47",
        addresses: [
          addr("203.0.118.47", {
            network: prefix,
            near: 31,
            hood: "203.0.118.0/24",
          }),
        ],
      }),
    ],
    networks: [
      network({
        prefix,
        listed: 214,
        size: 4096,
        first: "203.0.112.0",
        last: "203.0.127.255",
        cells: cellsWith({ 3: 10, 24: 31, 40: 173 }),
        marks: [{ from: 24, to: 24, listed: false }],
        trend: [
          { day: daysAgo(30), listed: 100 },
          { day: daysAgo(8), listed: 169 },
          { day: daysAgo(2), listed: 214 },
        ],
      }),
    ],
  });
  const { container } = render(<NetworkPage />);
  const row = (await screen.findByText("214 listed", count)).closest("li")!;
  expect(row).toHaveTextContent("▲ 45 (+27 %) in 7 days");
  expect(row).toHaveTextContent("5.2 % of 4,096 addresses");
  expect(screen.getByText(/^Around you:/, { selector: "p" })).toHaveTextContent(
    "Around you: 214 listed in 1 network, 45 more than a week ago",
  );
  expect(screen.getByRole("button", { name: "7 days ago" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  expect(container.querySelector(".spark svg")).not.toBeNull();

  fireEvent.click(screen.getByRole("button", { name: "yesterday" }));
  expect(row).toHaveTextContent("unchanged since yesterday");
  expect(screen.getByText(/^Around you:/)).toHaveTextContent(
    "214 listed in 1 network, as many as yesterday",
  );

  fireEvent.click(screen.getByRole("button", { name: "30 days ago" }));
  expect(row).toHaveTextContent("▲ 114 (+114 %) in 30 days");
  expect(screen.getByText(/^Around you:/)).toHaveTextContent(
    "114 more than a month ago",
  );

  // The strip: a part per cell, ours framed, the neighbours never red.
  const strip = within(row).getByRole("img", {
    name: "Where the listed sit between 203.0.112.0 and 203.0.127.255",
  });
  expect(strip.children).toHaveLength(64);
  expect([...strip.children].findIndex((c) => c.matches(".ours"))).toBe(24);
  expect(strip.querySelector(".struck")).toBeNull();
  expect(strip.children[40]).toHaveAttribute("title", "173 listed");
  expect(row).toHaveTextContent("31 of them next to you, in 203.0.118.0/24");
  expect(container.querySelector(".bad-t, .do-now")).toBeNull();
});

test("fewer, nothing to compare with, IPv6 and an empty block", async () => {
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({
        kind: "domain",
        value: "example.net",
        addresses: [
          addr("198.51.100.80", {
            network: "198.51.100.0/22",
            near: 0,
            hood: "198.51.100.0/24",
          }),
          addr("2001:db8::1", {
            network: "2001:db8::/32",
            near: 2,
            hood: "2001:db8::/48",
          }),
          addr("192.0.2.9", { network: "192.0.2.0/24" }),
        ],
      }),
    ],
    networks: [
      network({
        listed: 402,
        cells: cellsWith({ 9: 402 }),
        trend: [{ day: daysAgo(9), listed: 420 }],
      }),
      network({
        prefix: "2001:db8::/32",
        listed: 3,
        size: null,
        cells: cellsWith({ 1: 3 }),
      }),
      network({
        prefix: "192.0.2.0/24",
        listed: 0,
        size: 256,
        trend: [{ day: daysAgo(9), listed: 0 }],
      }),
      network({
        prefix: "192.0.9.0/24",
        listed: 0,
        size: 256,
        trend: [{ day: daysAgo(9), listed: 5 }],
      }),
      // Around no entry: it counts for nothing.
      network({ prefix: "192.0.0.0/8", listed: 9000, entries: [] }),
    ],
  });
  render(<NetworkPage />);
  const block = (text: string) =>
    screen.getByText(text).closest<HTMLElement>(".net-block")!;
  await screen.findByText("402 listed", count);

  const fell = block("198.51.100.0/22");
  expect(fell).toHaveTextContent("▼ 18 (−4 %) in 7 days");
  expect(fell).toHaveTextContent("None of them in 198.51.100.0/24");

  const six = block("2001:db8::/32");
  expect(six).toHaveTextContent("3 listed");
  expect(six).toHaveTextContent("counted since today");
  expect(six).toHaveTextContent("in this block");
  expect(six).not.toHaveTextContent("%");
  expect(six.querySelector("svg")).toBeNull();

  const empty = block("192.0.2.0/24");
  expect(empty).toHaveTextContent("None listed");
  // Empty then and empty now: nothing moved that would be worth a word.
  expect(empty).not.toHaveTextContent(/unchanged|counted/);
  expect(within(empty).queryByRole("img")).toBeNull();
  expect(block("192.0.9.0/24")).toHaveTextContent(
    "None listed▼ 5 (−100 %) in 7 days",
  );

  // The IPv6 block has no count a week old: it says nothing of how it moved.
  expect(screen.getByText(/^Around you:/)).toHaveTextContent(
    "Around you: 405 listed in 4 networks, 23 fewer than a week ago",
  );

  // Too young for a month.
  fireEvent.click(screen.getByRole("button", { name: "30 days ago" }));
  expect(fell).toHaveTextContent("counted for 10 days");
  expect(screen.getByText(/^Around you:/)).toHaveTextContent(/in 4 networks$/);
});

// A check without every block list counts too low: that is no fall.
test("a count that is only a part is compared with nothing", async () => {
  const week = [{ day: daysAgo(8), listed: 214 }];
  getNetworkMock.mockResolvedValue({
    entries: [entry()],
    networks: [
      network({ listed: 60, partial: true, trend: week }),
      network({ prefix: "192.0.2.0/24", listed: 10, trend: week }),
    ],
  });
  const { container } = render(<NetworkPage />);
  const part = (await screen.findByText("60 listed", count)).closest(
    ".net-block",
  )!;
  expect(part).toHaveTextContent("a block list could not be read");
  expect(part).not.toHaveTextContent(/▼|in 7 days/);
  // The line ends at the last full count: no dive at its end.
  expect(part.querySelector(".spark-line")).toBeNull();
  expect(screen.getByText("10 listed", count).closest("li")).toHaveTextContent(
    "▼ 204 (−95 %) in 7 days",
  );
  expect(screen.getByText(/^Around you:/)).toHaveTextContent(
    /70 listed in 2 networks$/,
  );
  expect(container.querySelector(".bad-t")).toBeNull();
});

// The count of a network has that of a network inside it in it.
test("nested networks are summed once", async () => {
  getNetworkMock.mockResolvedValue({
    entries: [entry(), entry({ id: 2, value: "203.0.7.7" })],
    networks: [
      network({
        prefix: "203.0.0.0/16",
        entries: [2],
        listed: 300,
        trend: [{ day: daysAgo(8), listed: 295 }],
      }),
      network({
        prefix: "203.0.112.0/22",
        listed: 40,
        inside: ["203.0.0.0/16"],
        trend: [{ day: daysAgo(8), listed: 35 }],
      }),
      // The network around this one has no entry and is not shown: it counts
      // itself.
      network({
        prefix: "198.51.100.0/24",
        listed: 7,
        inside: ["198.51.0.0/16"],
      }),
      network({ prefix: "198.51.0.0/16", entries: [], listed: 900 }),
    ],
  });
  render(<NetworkPage />);
  await screen.findByText("300 listed", count);
  expect(screen.getByText(/^Around you:/)).toHaveTextContent(
    "Around you: 307 listed in 3 networks, 5 more than a week ago",
  );
});

test("an entry says what it has behind it", async () => {
  const own = listing({ subject: "203.0.113.24", entryIds: [2] });
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({ id: 1, cleanSince: hoursAgo(24 * 212) }),
      entry({
        id: 2,
        value: "203.0.113.24",
        addresses: [addr("203.0.113.24", { network: "203.0.113.0/24" })],
        listings: [own],
        past: [
          { from: hoursAgo(24 * 50), until: hoursAgo(24 * 45) },
          { from: hoursAgo(24), until: null },
        ],
      }),
      entry({
        id: 3,
        value: "192.0.2.9",
        cleanSince: hoursAgo(24 * 9.5),
        past: [{ from: hoursAgo(24 * 12), until: hoursAgo(24 * 9.5) }],
      }),
      entry({
        id: 4,
        value: "192.0.2.10",
        lastChecked: null,
        cleanSince: hoursAgo(1),
      }),
    ],
    networks: [
      network({
        prefix: "203.0.113.0/24",
        entries: [2],
        listed: 5,
        own: 1,
        size: 256,
        cells: cellsWith({ 6: 1, 20: 4 }),
        marks: [
          { from: 6, to: 6, listed: false },
          { from: 6, to: 6, listed: true },
        ],
      }),
    ],
  });
  render(<NetworkPage />);
  await screen.findByText("5 listed", count);

  const clean = rowOf("198.51.100.7");
  expect(clean).toHaveTextContent("Clean for 6 months");
  expect(clean.querySelector(".past")).toBeNull();

  const listed = rowOf("203.0.113.24");
  expect(listed).toHaveTextContent("Listed 2 times in 90 days");
  expect(listed).not.toHaveTextContent("Clean for");
  // Six days of the first stay, and today.
  const days = [...listed.querySelector(".past")!.children];
  expect(days).toHaveLength(90);
  expect(days.filter((d) => d.matches(".on")).length).toBeGreaterThanOrEqual(7);
  expect(days[89]).toHaveClass("on");
  expect(days[60]).not.toHaveClass("on");
  // Its own listing is the one red part of the block.
  const strip = within(listed).getByRole("img");
  expect(strip.querySelectorAll(".struck")).toHaveLength(1);
  expect(strip.children[6]).toHaveClass("struck", "ours");
  // The line of the listing below is the only .hit: the strip has none, or
  // the red part would take the row's whole width.
  expect(listed.querySelectorAll(".hit")).toHaveLength(1);

  expect(rowOf("192.0.2.9")).toHaveTextContent(
    "Clean for 9 days, listed once in 90 days",
  );
  // Not checked yet: nothing is known that could be called clean.
  expect(rowOf("192.0.2.10")).not.toHaveTextContent("Clean for");
});

test("adds an entry and reloads; the hub's refusal is shown", async () => {
  getNetworkMock.mockResolvedValue({ entries: [], networks: [] });
  render(<NetworkPage />);
  expect(await screen.findByText(/Nothing watched yet/)).toBeInTheDocument();
  const value = screen.getByRole("textbox", {
    name: "Address, domain or subnet",
  });
  const add = screen.getByRole("button", { name: "Watch" });

  fireEvent.change(value, { target: { value: "  " } });
  fireEvent.click(add);
  expect(addEntryMock).not.toHaveBeenCalled();

  addEntryMock.mockRejectedValueOnce(new Error("10.0.0.1 is not public"));
  fireEvent.change(value, { target: { value: "10.0.0.1" } });
  fireEvent.click(add);
  expect(add).toBeDisabled();
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "10.0.0.1 is not public",
  );
  expect(value).toHaveValue("10.0.0.1");
  await waitFor(() => expect(add).toBeEnabled());

  addEntryMock.mockRejectedValueOnce(new Error("already watched"));
  fireEvent.click(add);
  expect(await screen.findByText("already watched")).toBeInTheDocument();
  await waitFor(() => expect(add).toBeEnabled());
  expect(getNetworkMock).toHaveBeenCalledTimes(1);

  addEntryMock.mockResolvedValueOnce(entry());
  getNetworkMock.mockResolvedValue({ entries: [entry()], networks: [] });
  fireEvent.change(value, { target: { value: " 198.51.100.7 " } });
  fireEvent.change(screen.getByRole("textbox", { name: "Label" }), {
    target: { value: "home" },
  });
  fireEvent.click(add);
  expect(addEntryMock).toHaveBeenLastCalledWith("198.51.100.7", "home");
  expect(await screen.findByText("198.51.100.7")).toBeInTheDocument();
  expect(value).toHaveValue("");
  expect(screen.queryByRole("alert")).toBeNull();
});

test("removes an entry only once confirmed", async () => {
  getNetworkMock.mockResolvedValue({ entries: [entry()], networks: [] });
  const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
  render(<NetworkPage />);
  const remove = await screen.findByRole("button", {
    name: "Remove 198.51.100.7",
  });
  fireEvent.click(remove);
  expect(confirm).toHaveBeenCalledWith("Stop watching 198.51.100.7?");
  expect(deleteEntryMock).not.toHaveBeenCalled();

  confirm.mockReturnValue(true);
  deleteEntryMock.mockRejectedValueOnce(new Error("offline"));
  fireEvent.click(remove);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not remove: offline",
  );
  await waitFor(() => expect(remove).toBeEnabled());

  deleteEntryMock.mockResolvedValueOnce(undefined);
  getNetworkMock.mockResolvedValue({ entries: [], networks: [] });
  fireEvent.click(remove);
  expect(deleteEntryMock).toHaveBeenLastCalledWith(1);
  expect(await screen.findByText(/Nothing watched yet/)).toBeInTheDocument();
});

test("a failed load offers a retry", async () => {
  getNetworkMock.mockRejectedValue(new Error("offline"));
  render(<NetworkPage />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
  getNetworkMock.mockResolvedValue({ entries: [entry()], networks: [] });
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText(/^Clean/)).toBeInTheDocument();
});

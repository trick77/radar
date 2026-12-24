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

function entry(over: Partial<EntryRow> = {}): EntryRow {
  const value = over.value ?? "198.51.100.7";
  return {
    id: 1,
    kind: "address",
    value,
    label: "",
    addresses: [{ address: value, since: hoursAgo(48), drop: "" }],
    earlier: [],
    error: "",
    lastChecked: hoursAgo(2),
    listings: [],
    ...over,
  };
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
          { address: "198.51.100.80", since: hoursAgo(5), drop: "" },
          { address: "2001:db8::1", since: hoursAgo(5), drop: "SBL9" },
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

// Other people's addresses in the provider's network are no finding of ours.
test("listed neighbours and a DROP entry leave an address clean", async () => {
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({
        addresses: [
          { address: "198.51.100.7", since: hoursAgo(48), drop: "SBL123" },
        ],
      }),
    ],
    networks: [network({ listed: 31, own: 2, drop: "SBL123" })],
  });
  const { container } = render(<NetworkPage />);
  expect(await screen.findByText(/^Clean/)).toBeInTheDocument();
  expect(screen.getByText("31 listed")).toBeInTheDocument();
  expect(screen.getByText("in this block, 2 yours")).toBeInTheDocument();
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

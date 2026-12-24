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

const groupOf = (text: string) =>
  within(screen.getByText(text).closest("tbody")!);
const rowOf = (link: HTMLElement) => within(link.closest("tr")!);

test("groups the entries by announced network, the unknown ones last", async () => {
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
  expect(await screen.findByText("3 entries, 0 listed")).toBeInTheDocument();

  const four = groupOf("198.51.100.0/22");
  expect(four.getByText("AS64510 Example Broadband")).toBeInTheDocument();
  expect(four.getByText("nothing listed")).toBeInTheDocument();
  expect(four.getByRole("link", { name: "198.51.100.7" })).toHaveAttribute(
    "href",
    "/a/198.51.100.7",
  );
  expect(four.getByText("example.net")).toBeInTheDocument();
  expect(four.getByRole("link", { name: "198.51.100.80" })).toHaveAttribute(
    "href",
    "/a/198.51.100.80",
  );
  expect(four.getByText("no such host")).toBeInTheDocument();
  expect(four.getByText("on Spamhaus DROP (SBL9)")).toBeInTheDocument();
  expect(four.getByText(/until 01.12.2026/)).toHaveTextContent(
    "earlier 198.51.100.81, until 01.12.2026",
  );
  // The domain leads into both networks.
  expect(groupOf("2001:db8::/32").getByText("example.net")).toBeInTheDocument();

  const none = groupOf("No announced network known");
  expect(none.getByRole("link", { name: "192.0.2.9" })).toBeInTheDocument();
  expect(none.getByText("backup")).toBeInTheDocument();
  expect(none.getByText("Not checked yet")).toHaveClass("text-muted");
  expect(none.queryByText("Clean")).toBeNull();
  expect(none.queryByText("example.net")).toBeNull();
  const bodies = [...document.querySelectorAll("tbody")];
  expect(bodies).toHaveLength(3);
  expect(bodies[2]).toHaveTextContent("No announced network known");
});

// Other people's addresses in the provider's network are no finding of ours.
test("listed neighbours and a DROP entry stay information", async () => {
  getNetworkMock.mockResolvedValue({
    entries: [entry()],
    networks: [network({ listed: 31, own: 0, drop: "SBL123" })],
  });
  const { container } = render(<NetworkPage />);
  expect(
    await screen.findByText("31 listed addresses in this network, 0 yours"),
  ).toBeInTheDocument();
  expect(screen.getByText("on Spamhaus DROP (SBL123)")).toBeInTheDocument();
  expect(screen.getByText("Clean")).toBeInTheDocument();
  expect(screen.getByText("1 entry, 0 listed")).toBeInTheDocument();
  expect(screen.queryByText("Act now")).toBeNull();
  expect(container.querySelector(".do, .pill, .bad-t")).toBeNull();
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
  expect(screen.getByText("Not checked yet")).toBeInTheDocument();
  expect(screen.queryByText("Clean")).toBeNull();
});

test("a subnet's listed addresses stand below it and count once", async () => {
  const shared = listing({ names: ["office", "mail.example.net"] });
  const muted = listing({ id: 2, subject: "203.0.113.207", muted: true });
  getNetworkMock.mockResolvedValue({
    entries: [
      entry({
        id: 2,
        kind: "subnet",
        value: "203.0.113.0/24",
        listings: [
          {
            ...shared,
            network: { prefix: "203.0.112.0/23", asn: 1, asName: "" },
          },
          muted,
        ],
      }),
      entry({ id: 4, value: "203.0.113.24", listings: [shared] }),
      entry({ id: 5, value: "203.0.113.207", listings: [muted] }),
    ],
    networks: [],
  });
  render(<NetworkPage />);
  expect(await screen.findByText("3 entries, 2 listed")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "203.0.113.0/24" })).toHaveAttribute(
    "href",
    "/a/203.0.113.0-24",
  );
  expect(screen.getByText("2 listed")).toHaveClass("bad-t");

  const [sub, own] = screen.getAllByRole("link", { name: "203.0.113.24" });
  expect(sub.closest("tr")).toHaveClass("sub");
  expect(rowOf(sub).getByText("Act now")).toHaveClass("do-now");
  expect(rowOf(sub).getByText("office, mail.example.net")).toBeInTheDocument();
  expect(rowOf(sub).getByText(/on 1 feed: blocklist.de/)).toBeInTheDocument();
  expect(rowOf(sub).getByText("203.0.112.0/23")).toBeInTheDocument();
  // An address entry is its own listing: no row below it.
  expect(own.closest("tr")).not.toHaveClass("sub");
  expect(rowOf(own).getByText("1 listed")).toHaveClass("bad-t");
  expect(document.querySelectorAll("tr.sub")).toHaveLength(2);
  expect(screen.getByText("1 listed, muted")).not.toHaveClass("bad-t");
});

test("adds an entry and reloads; the hub's refusal is shown", async () => {
  getNetworkMock.mockResolvedValue({ entries: [], networks: [] });
  render(<NetworkPage />);
  expect(await screen.findByText(/Nothing watched yet/)).toBeInTheDocument();
  const value = screen.getByRole("textbox", {
    name: "Address, domain or subnet",
  });
  const add = screen.getByRole("button", { name: "Add" });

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
  expect(
    await screen.findByRole("link", { name: "198.51.100.7" }),
  ).toBeInTheDocument();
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
  expect(await screen.findByText("Clean")).toBeInTheDocument();
});

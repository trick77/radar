import { render, screen, within } from "@testing-library/react";

import { getAddress } from "../api/client";
import type { AddressDetail, ListingRow } from "../api/types";
import { hoursAgo } from "../test/fixtures";
import { AddressPage } from "./Address";

vi.mock("../api/client", () => ({
  getAddress: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getAddressMock = vi.mocked(getAddress);
const subject = "203.0.113.24";

function listing(over: Partial<ListingRow> = {}): ListingRow {
  return {
    id: 1,
    subject,
    names: ["mail.example.net"],
    entryIds: [1],
    feeds: [
      {
        feed: "ipsum",
        detail: "3 lists",
        firstSeen: hoursAgo(50),
        lastSeen: hoursAgo(1),
        goneAt: null,
      },
      {
        feed: "cins",
        detail: "",
        firstSeen: hoursAgo(80),
        lastSeen: hoursAgo(30),
        goneAt: hoursAgo(5),
      },
    ],
    firstSeen: hoursAgo(80),
    lastSeen: hoursAgo(1),
    resolvedAt: null,
    muted: false,
    muteToken: "7.abc",
    network: null,
    ...over,
  };
}

function detail(over: Partial<AddressDetail> = {}): AddressDetail {
  const base = { earlier: [], error: "", lastChecked: null, listings: [] };
  return {
    subject,
    names: ["mail.example.net", "office"],
    entries: [
      {
        ...base,
        id: 1,
        kind: "domain",
        value: "mail.example.net",
        label: "mail",
        addresses: [{ address: subject, since: hoursAgo(90), drop: "SBL7" }],
      },
      {
        ...base,
        id: 2,
        kind: "subnet",
        value: "203.0.113.0/24",
        label: "",
        addresses: [
          { address: "203.0.113.0/24", since: hoursAgo(90), drop: "SBL8" },
        ],
      },
    ],
    listing: null,
    network: null,
    history: [],
    ...over,
  };
}

afterEach(() => getAddressMock.mockReset());

test("a listed address: feeds, mute link, network, entries, history", async () => {
  getAddressMock.mockResolvedValue(
    detail({
      listing: listing(),
      network: {
        prefix: "203.0.112.0/22",
        asn: 64500,
        asName: "Example Hosting",
        listed: 31,
        own: 1,
        drop: "SBL123",
        entries: [1, 2],
      },
      history: [
        {
          at: "2026-12-22T13:05:00Z",
          kind: "listing-new",
          productId: "",
          vulnId: "",
          text: "listed on IPsum",
        },
        {
          at: "2026-12-21T13:05:00Z",
          kind: "alert-sent",
          productId: "",
          vulnId: "",
          text: "pushed",
        },
      ],
    }),
  );
  render(<AddressPage subject={subject} />);
  expect(await screen.findByText("Act now")).toBeInTheDocument();
  expect(getAddressMock).toHaveBeenCalledWith(subject);
  expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(subject);
  expect(screen.getByText("mail.example.net, office")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Mute" })).toHaveAttribute(
    "href",
    "/m/7.abc",
  );

  const ipsum = screen.getByText("IPsum").closest("tr")!;
  expect(ipsum).not.toHaveClass("quiet");
  expect(within(ipsum).getByText("3 lists")).toBeInTheDocument();
  expect(within(ipsum).getByText("2 days ago")).toBeInTheDocument();
  // A feed that dropped it stays, greyed.
  const cins = screen.getByText("CINS Army").closest("tr")!;
  expect(cins).toHaveClass("quiet");
  expect(within(cins).getByText(/^delisted/)).toHaveTextContent(
    "delisted 5 h ago",
  );

  expect(screen.getByText("203.0.112.0/22").closest("p")).toHaveTextContent(
    "203.0.112.0/22, AS64500 Example Hosting",
  );
  expect(
    screen.getByText("31 of the listed addresses in this network, 1 yours"),
  ).toBeInTheDocument();
  expect(screen.getByText("on Spamhaus DROP (SBL123)")).toBeInTheDocument();

  expect(screen.getByText("domain").closest("li")).toHaveTextContent(
    "domainmail.example.netmail",
  );
  expect(screen.getByRole("link", { name: "203.0.113.0/24" })).toHaveAttribute(
    "href",
    "/a/203.0.113.0-24",
  );
  expect(screen.getByText("listed on IPsum").closest("li")).toHaveTextContent(
    "22.12.2026 14:05Listedlisted on IPsum",
  );
  expect(screen.getByText("alert sent")).toBeInTheDocument();
});

test("a clean address in no known network", async () => {
  getAddressMock.mockResolvedValue(detail());
  render(<AddressPage subject={subject} />);
  expect(await screen.findByText("Clean")).toBeInTheDocument();
  expect(screen.getByText("Not on any feed.")).toBeInTheDocument();
  expect(screen.getByText("No announced network known.")).toBeInTheDocument();
  // Its own DROP entry shows without a network, the subnet's is not its own.
  expect(screen.getByText(/itself is on Spamhaus DROP/)).toHaveTextContent(
    "203.0.113.24 itself is on Spamhaus DROP (SBL7)",
  );
  expect(screen.queryByText(/SBL8/)).toBeNull();
  expect(screen.getByText("No events yet.")).toBeInTheDocument();
  expect(screen.queryByText("Act now")).toBeNull();
  expect(screen.queryByRole("link", { name: "Mute" })).toBeNull();
});

test("muted and resolved listings are quiet", async () => {
  getAddressMock.mockResolvedValue(
    detail({ listing: listing({ muted: true }) }),
  );
  const { unmount } = render(<AddressPage subject={subject} />);
  expect(await screen.findByText("Muted")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Unmute" })).toBeInTheDocument();
  expect(screen.queryByText("Act now")).toBeNull();
  unmount();

  getAddressMock.mockResolvedValue(
    detail({ entries: [], listing: listing({ resolvedAt: hoursAgo(1) }) }),
  );
  render(<AddressPage subject={subject} />);
  expect(await screen.findByText("Clean")).toBeInTheDocument();
  expect(screen.getByText("IPsum")).toBeInTheDocument();
  expect(screen.getByText("No entry leads here any more.")).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Mute" })).toBeNull();
});

test("an unknown address is not found; other errors an alert", async () => {
  getAddressMock.mockRejectedValue(
    Object.assign(new Error("not found"), { status: 404 }),
  );
  const { unmount } = render(<AddressPage subject={subject} />);
  expect(
    await screen.findByRole("heading", { name: "Not found" }),
  ).toBeInTheDocument();
  unmount();

  getAddressMock.mockRejectedValue(new Error("offline"));
  render(<AddressPage subject={subject} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
});

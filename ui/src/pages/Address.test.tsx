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
        goneAt: hoursAgo(5.5),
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
  const base = {
    earlier: [],
    error: "",
    lastChecked: hoursAgo(1),
    listings: [],
  };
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
    screen.getByText("31 listed addresses in this network, 1 yours"),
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

test("an address no feed was read for is not clean", async () => {
  const d = detail();
  d.entries = d.entries.map((e) => ({ ...e, lastChecked: null }));
  getAddressMock.mockResolvedValue(d);
  render(<AddressPage subject={subject} />);
  expect(await screen.findByText("Not checked yet")).toHaveClass("text-muted");
  expect(screen.queryByText("Clean")).toBeNull();
  expect(screen.queryByText("Not on any feed.")).toBeNull();
});

test("a watched subnet shows what is listed inside it", async () => {
  const net = "203.0.113.0/24";
  const inside = [
    listing({ id: 3 }),
    listing({ id: 4, subject: "203.0.113.128/25", muted: true }),
  ];
  const subnet = (listings: ListingRow[], own: ListingRow | null = null) => {
    const [, e] = detail().entries;
    // A wider subnet leads here too; what is listed elsewhere in it is not
    // inside this one.
    const wide = {
      ...e,
      id: 9,
      value: "203.0.0.0/16",
      listings: [...listings, listing({ id: 5, subject: "203.0.7.7" })],
    };
    return detail({
      subject: net,
      entries: [{ ...e, listings }, wide],
      listing: own,
    });
  };
  getAddressMock.mockResolvedValue(subnet(inside));
  const { unmount } = render(<AddressPage subject={net} />);
  expect(await screen.findByText("2 listed")).toHaveClass("bad-t");
  expect(screen.queryByText("Clean")).toBeNull();
  expect(screen.queryByText("Not on any feed.")).toBeNull();
  const rows = within(screen.getByRole("list", { name: "Listed inside" }));
  expect(rows.getAllByRole("listitem")).toHaveLength(2);
  expect(rows.getByRole("link", { name: subject })).toHaveAttribute(
    "href",
    "/a/203.0.113.24",
  );
  expect(rows.getByRole("link", { name: "203.0.113.128/25" })).toHaveAttribute(
    "href",
    "/a/203.0.113.128-25",
  );
  unmount();

  // Its own listing stands in its feeds table, not among the ones inside.
  const own = listing({ id: 6, subject: net, muted: true });
  getAddressMock.mockResolvedValue(subnet([own, inside[1]!], own));
  render(<AddressPage subject={net} />);
  expect(await screen.findByText("1 listed, muted")).toBeInTheDocument();
  expect(screen.getByText("IPsum").closest("table")).toBeInTheDocument();
  expect(
    within(screen.getByRole("list", { name: "Listed inside" })).getAllByRole(
      "listitem",
    ),
  ).toHaveLength(1);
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
    detail({ listing: listing({ resolvedAt: hoursAgo(1) }) }),
  );
  render(<AddressPage subject={subject} />);
  expect(await screen.findByText("Clean")).toBeInTheDocument();
  expect(screen.getByText("IPsum")).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Mute" })).toBeNull();
});

test("an address nobody watches any more is neither clean nor listed", async () => {
  const event = { productId: "", vulnId: "", kind: "listing-resolved" };
  const history = [
    {
      ...event,
      at: "2026-12-22T13:05:00Z",
      text: `${subject} no longer watched`,
    },
    {
      ...event,
      at: "2026-12-21T13:05:00Z",
      text: `${subject} no longer listed`,
    },
  ];
  // Resolved with its entry, or still open until the next pass.
  for (const resolvedAt of [hoursAgo(1), null]) {
    getAddressMock.mockResolvedValue(
      detail({ entries: [], listing: listing({ resolvedAt }), history }),
    );
    const { unmount } = render(<AddressPage subject={subject} />);
    expect(await screen.findByText("Not watched")).toHaveClass("text-muted");
    expect(screen.queryByText("Clean")).toBeNull();
    expect(screen.queryByText("Act now")).toBeNull();
    expect(screen.getByText("IPsum")).toBeInTheDocument();
    expect(
      screen.getByText("No entry leads here any more."),
    ).toBeInTheDocument();
    expect(
      screen.getByText(`${subject} no longer watched`).closest("li"),
    ).toHaveTextContent(/14:05No longer watched203/);
    expect(
      screen.getByText(`${subject} no longer listed`).closest("li"),
    ).toHaveTextContent(/14:05Delisted203/);
    unmount();
  }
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

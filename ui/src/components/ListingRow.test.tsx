import { render, screen } from "@testing-library/react";

import type { ListingFeed, ListingRow as Listing } from "../api/types";
import { hoursAgo } from "../test/fixtures";
import { feedName, feedsText, ListingRow } from "./ListingRow";

function feed(name: string, goneAt: string | null = null): ListingFeed {
  return {
    feed: name,
    detail: "",
    firstSeen: hoursAgo(60),
    lastSeen: hoursAgo(0.21),
    goneAt,
  };
}

function listing(over: Partial<Listing> = {}): Listing {
  return {
    id: 1,
    subject: "198.51.100.80",
    names: ["mail.example.net", "example.net"],
    entryIds: [1, 2],
    feeds: [feed("blocklist_de"), feed("cins")],
    firstSeen: hoursAgo(60),
    lastSeen: hoursAgo(0.21),
    resolvedAt: null,
    muted: false,
    muteToken: "tok",
    network: {
      prefix: "198.51.100.0/22",
      asn: 64510,
      asName: "Example Broadband",
    },
    ...over,
  };
}

test("feeds have names for people, an unknown one its key", () => {
  expect(
    ["blocklist_de", "cins", "ipsum", "et_compromised", "new_feed"].map(
      feedName,
    ),
  ).toEqual([
    "blocklist.de",
    "CINS Army",
    "IPsum",
    "Emerging Threats compromised",
    "new_feed",
  ]);
});

test("an open listing names only the feeds that still list it", () => {
  const feeds = [feed("ipsum"), feed("cins", hoursAgo(5))];
  expect(feedsText({ feeds, resolvedAt: null })).toBe("on 1 feed: IPsum");
  expect(feedsText({ feeds, resolvedAt: hoursAgo(1) })).toBe(
    "was on 2 feeds: IPsum, CINS Army",
  );
});

test("shows the address, its names, feeds and age", () => {
  const { container, rerender } = render(<ListingRow listing={listing()} />);
  expect(screen.getByRole("link", { name: "198.51.100.80" })).toHaveAttribute(
    "href",
    "/a/198.51.100.80",
  );
  expect(screen.getByText("Act now")).toHaveClass("do-now");
  expect(screen.getByText("mail.example.net, example.net")).toBeInTheDocument();
  expect(
    screen.getByText("on 2 feeds: blocklist.de, CINS Army"),
  ).toBeInTheDocument();
  expect(screen.getByText("2 days")).toBeInTheDocument();
  expect(container).not.toHaveTextContent("AS64510");
  expect(container.firstChild).not.toHaveClass("quiet");

  rerender(<ListingRow listing={listing()} showNetwork />);
  expect(container).toHaveTextContent(
    "in 198.51.100.0/22, AS64510 Example Broadband",
  );
  rerender(<ListingRow listing={listing({ network: null })} showNetwork />);
  expect(container).not.toHaveTextContent("AS64510");
});

test("a prefix links to its page without a slash", () => {
  render(<ListingRow listing={listing({ subject: "203.0.113.128/25" })} />);
  expect(
    screen.getByRole("link", { name: "203.0.113.128/25" }),
  ).toHaveAttribute("href", "/a/203.0.113.128-25");
});

test("muted and resolved listings are quiet", () => {
  const { container, rerender } = render(
    <ListingRow listing={listing({ muted: true })} />,
  );
  expect(container.firstChild).toHaveClass("quiet");
  expect(screen.getByText("muted")).toBeInTheDocument();
  expect(screen.getByText("Act now")).not.toHaveClass("do-now");

  rerender(<ListingRow listing={listing({ resolvedAt: hoursAgo(1) })} />);
  expect(container.firstChild).toHaveClass("quiet");
  expect(screen.getByText("Resolved")).toBeInTheDocument();
  expect(screen.queryByText("Act now")).toBeNull();
});

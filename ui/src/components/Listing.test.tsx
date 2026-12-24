import { render, screen } from "@testing-library/react";

import type { ListingFeed } from "../api/types";
import { hoursAgo } from "../test/fixtures";
import { feedName, feedsText, ListingBadge, ListingSubject } from "./Listing";

function feed(
  name: string,
  goneAt: string | null = null,
  detail = "",
): ListingFeed {
  return {
    feed: name,
    detail,
    firstSeen: hoursAgo(60),
    lastSeen: hoursAgo(0.21),
    goneAt,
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
  const feeds = [feed("ipsum", null, "on 3 lists"), feed("cins", hoursAgo(5))];
  expect(feedsText({ feeds, resolvedAt: null })).toBe(
    "on 1 feed: IPsum (on 3 lists)",
  );
  expect(feedsText({ feeds, resolvedAt: hoursAgo(1) })).toBe(
    "was on 2 feeds: IPsum (on 3 lists), CINS Army",
  );
});

test("the badge is loud only while open and not muted", () => {
  const { rerender } = render(
    <ListingBadge listing={{ muted: false, resolvedAt: null }} />,
  );
  expect(screen.getByText("Act now")).toHaveClass("do-now");
  rerender(<ListingBadge listing={{ muted: true, resolvedAt: null }} />);
  expect(screen.getByText("Act now")).not.toHaveClass("do-now");
  expect(screen.getByText("muted")).toBeInTheDocument();
  rerender(
    <ListingBadge listing={{ muted: false, resolvedAt: hoursAgo(1) }} />,
  );
  expect(screen.getByText("Resolved")).toBeInTheDocument();
  expect(screen.queryByText("Act now")).toBeNull();
});

test("the subject leads to the network page", () => {
  render(
    <ListingSubject
      listing={{ subject: "203.0.113.128/25", names: ["office", "mail"] }}
    />,
  );
  expect(
    screen.getByRole("link", { name: "203.0.113.128/25" }),
  ).toHaveAttribute("href", "/network");
  expect(screen.getByText("office, mail")).toBeInTheDocument();
});

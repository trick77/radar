import { fireEvent, render, screen, within } from "@testing-library/react";

import { getFindings } from "../api/client";
import type {
  FindingList,
  ListingFeed,
  ListingRow,
  Overview,
} from "../api/types";
import type { ApiState } from "../data";
import { finding, hoursAgo, overview, product } from "../test/fixtures";
import { OverviewPage } from "./Overview";

vi.mock("../api/client", () => ({
  getFindings: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getFindingsMock = vi.mocked(getFindings);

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

function show(list: FindingList, over: Partial<ApiState<Overview>> = {}) {
  getFindingsMock.mockResolvedValue(list);
  const state: ApiState<Overview> = {
    data: overview(),
    error: undefined,
    loading: false,
    reload: vi.fn(),
    ...over,
  };
  render(<OverviewPage state={state} />);
  return state;
}

const region = (name: string) => within(screen.getByRole("region", { name }));

afterEach(() => {
  getFindingsMock.mockReset();
});

test("lists findings and listings, now before soon, newest first", async () => {
  show({
    findings: [
      finding({
        id: 2,
        vulnId: "CVE-2026-2",
        level: "soon",
        action: "soon",
        firstSeen: hoursAgo(1.5),
      }),
      finding({ firstSeen: hoursAgo(100) }),
    ],
    listings: [listing()],
  });
  await screen.findByText("Act now");
  const rows = region("Needs action").getAllByRole("listitem");
  expect(rows).toHaveLength(3);

  expect(rows[0]).toHaveTextContent("Act now");
  expect(rows[0]).toHaveTextContent("mail.example.net, example.net");
  expect(rows[0]).toHaveTextContent("on 2 feeds: blocklist.de, CINS Army");
  expect(
    within(rows[0]).getByRole("link", { name: "198.51.100.80" }),
  ).toHaveAttribute("href", "/a/198.51.100.80");

  expect(rows[1]).toHaveTextContent("Patch now");
  expect(rows[1]).toHaveTextContent("Memory corruption in stream filters");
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

test("leaves out what asks for nothing now", async () => {
  show({
    findings: [
      finding(),
      finding({
        id: 2,
        vulnId: "CVE-2026-2",
        level: "watch",
        action: "watch",
      }),
      // Its level is now, but there is no fix to install.
      finding({ id: 3, vulnId: "CVE-2026-3", action: "nofix" }),
    ],
    listings: [
      listing({ muted: true }),
      listing({ id: 2, subject: "203.0.113.24", resolvedAt: hoursAgo(1.5) }),
    ],
  });
  expect(
    await screen.findByRole("link", { name: "CVE-2026-1" }),
  ).toBeInTheDocument();
  expect(region("Needs action").getAllByRole("listitem")).toHaveLength(1);
});

test("says when nothing needs action, also without listings", async () => {
  show({ findings: [] });
  expect(await screen.findByText("Nothing needs action.")).toBeInTheDocument();
  expect(
    screen.getByRole("heading", { level: 1, name: "Overview" }),
  ).toBeInTheDocument();
});

test("sums up software and network", async () => {
  show(
    { findings: [] },
    {
      data: overview({
        products: [
          product({
            id: "java",
            name: "Java",
            level: "clear",
            counts: { now: 0, soon: 0, nofix: 0, watch: 0 },
          }),
          product(),
        ],
        network: { entries: 6, watched: 9, listed: 3 },
      }),
    },
  );
  await screen.findByText("Nothing needs action.");
  const software = region("Software");
  expect(software.getByRole("link", { name: "Software" })).toHaveAttribute(
    "href",
    "/software",
  );
  const rows = software.getAllByRole("listitem");
  expect(rows[0]).toHaveTextContent("PHP 8.3.301 now, 2 soon");
  expect(rows[1]).toHaveTextContent("Java 8.3.30Nothing open");
  expect(software.getByRole("link", { name: "PHP" })).toHaveAttribute(
    "href",
    "/p/php",
  );

  const network = region("Network");
  expect(network.getByRole("link", { name: "Network" })).toHaveAttribute(
    "href",
    "/network",
  );
  expect(network.getByRole("listitem")).toHaveTextContent(
    "6 entries, 9 addresses watched, 3 listed",
  );
  expect(network.getByText("3 listed")).toHaveClass("bad-t");
});

test("offers to add an address when none is watched", async () => {
  show({ findings: [] });
  await screen.findByText("Nothing needs action.");
  expect(
    region("Network").getByRole("link", { name: "Add an address" }),
  ).toHaveAttribute("href", "/network");
});

test("a failed findings load claims nothing and can be retried", async () => {
  getFindingsMock.mockRejectedValueOnce(new Error("boom"));
  const state = show({ findings: [], listings: [listing()] });
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not load: boom",
  );
  expect(screen.queryByText("Nothing needs action.")).toBeNull();
  expect(screen.getByRole("region", { name: "Software" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("Act now")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).toBeNull();
  // Only what failed is loaded again.
  expect(state.reload).not.toHaveBeenCalled();
});

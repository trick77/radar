import { render, screen } from "@testing-library/react";

import type { ExposureRow, ListingRow, Overview } from "../api/types";
import { overview, product } from "../test/fixtures";
import { History, historyRows } from "./History";

const now = Date.parse("2026-12-29T12:00:00Z");
const daysAgo = (d: number) => new Date(now - d * 24 * 3_600_000).toISOString();

const open = (
  action: ExposureRow["action"],
  from: number,
  muted = false,
): ExposureRow => ({
  vulnId: `CVE-${action}-${from}`,
  action,
  from: daysAgo(from),
  to: null,
  muted,
});

const closed = (from: number, to: number): ExposureRow => ({
  ...open("now", from),
  to: daysAgo(to),
});

function listing(
  subject: string,
  from: number,
  to: number | null = null,
  over: Partial<ListingRow> = {},
): ListingRow {
  return {
    id: from,
    subject,
    names: [],
    entryIds: [],
    feeds: [],
    firstSeen: daysAgo(from),
    lastSeen: daysAgo(to ?? 0),
    resolvedAt: to === null ? null : daysAgo(to),
    muted: false,
    muteToken: "",
    network: null,
    ...over,
  };
}

// data has a product per key of exposure, named like it.
function data(
  exposure: Overview["exposure"],
  net: Partial<Overview["network"]> = {},
): Overview {
  const base = overview();
  return overview({
    products: Object.keys(exposure).map((id) => product({ id, name: id })),
    exposure,
    network: { ...base.network, ...net },
  });
}

const rowNames = (o: Overview) => historyRows(o, now).rows.map((r) => r.name);

// drawn renders the rows and reads the only one's segments, bottom to top.
function drawn(o: Overview) {
  render(<History rows={historyRows(o, now).rows} now={now} />);
  const bar = screen.getByRole("img");
  return {
    label: bar.getAttribute("aria-label"),
    title: bar.title,
    segments: ([...bar.children] as HTMLElement[]).map((s) => [
      s.className,
      Math.round(100 - parseFloat(s.style.width) - parseFloat(s.style.right)),
      Math.round(100 - parseFloat(s.style.right)),
    ]),
  };
}

test("levels lie on each other, each from its first day, now on top", () => {
  const { label, title, segments } = drawn(
    data({
      Moodle: [open("now", 2.1), open("now", 1), open("watch", 40.1)],
    }),
  );
  expect(segments).toEqual([
    ["is-watch", 0, 100],
    ["is-now", 93, 100],
  ]);
  expect(label).toBe(
    "Moodle: now, open for 2 days; to watch, open for 40 days",
  );
  expect(title).toBe(label);
});

test("every level has its place in the stack, muted at the bottom", () => {
  const { label, segments } = drawn(
    data({
      All: [
        open("now", 3),
        open("soon", 6),
        open("nofix", 9),
        open("watch", 12),
        open("now", 15, true),
      ],
    }),
  );
  expect(segments).toEqual([
    ["is-muted", 50, 100],
    ["is-watch", 60, 100],
    ["is-nofix", 70, 100],
    ["is-soon", 80, 100],
    ["is-now", 90, 100],
  ]);
  expect(label).toBe(
    "All: now, open for 3 days; soon, open for 6 days; no fix yet, open for 9 days; to watch, open for 12 days; muted, open for 15 days",
  );
});

test("a name that may be cut is there in full on hover", () => {
  const o = data(
    { "A product with quite a long name": [open("now", 2)] },
    { listings: [listing("2001:db8:1234:5678:9abc:def0:1234:5678", 3)] },
  );
  render(<History rows={historyRows(o, now).rows} now={now} />);
  expect(screen.getAllByRole("link").map((l) => l.title)).toEqual([
    "A product with quite a long name",
    "2001:db8:1234:5678:9abc:def0:1234:5678",
  ]);
});

test("what has only closed rows is told from what has an open one", () => {
  const o = data(
    {
      Closed: [closed(9, 2)],
      Open: [closed(9, 2), open("watch", 5)],
      Quiet: [],
    },
    {
      listings: [listing("203.0.113.14", 3, null, { entryIds: [2] })],
      ended: [
        listing("198.51.100.7", 10, 8, { entryIds: [1, 2] }),
        listing("198.51.100.8", 60, 40, { entryIds: [3] }),
      ],
      watched: [1, 2, 3].map((id) => ({
        id,
        value: `host${id}.example.org`,
        standing: id === 2 ? "listed" : "unchecked",
        feeds: 0,
      })),
    },
  );
  const { closedProducts, closedEntries } = historyRows(o, now);
  expect(closedProducts.map((p) => p.name)).toEqual(["Closed"]);
  expect(closedEntries.map((w) => w.id)).toEqual([1]);
});

test("what ended is not drawn while something is open", () => {
  const { segments } = drawn(
    data(
      {},
      {
        listings: [listing("203.0.113.14", 3)],
        ended: [listing("203.0.113.14", 20, 10)],
      },
    ),
  );
  expect(segments).toEqual([["is-now", 90, 100]]);
});

test("a closed row draws every piece, the latest end last", () => {
  const { label, segments } = drawn(
    data({ Authentik: [closed(21, 18.1), closed(40, 27), closed(90, 31)] }),
  );
  expect(segments).toEqual([
    ["is-closed", 0, 10],
    ["is-closed", 30, 40],
  ]);
  expect(label).toBe("Authentik: nothing open, closed 18 days ago");
  expect(screen.getByRole("listitem")).toHaveClass("over");
});

test("what ended follows the open rows, before the window it has none", () => {
  const o = data(
    {
      Caddy: [closed(27, 26)],
      Old: [closed(60, 31)],
      Never: [],
      Quiet: [open("watch", 80, true)],
    },
    {
      ended: [
        listing("2001:db8:40::7", 11, 9, { entryIds: [1] }),
        listing("198.51.100.7", 60, 40, { entryIds: [2] }),
      ],
      watched: [
        { id: 1, value: "2001:db8:40::7", standing: "clean", feeds: 0 },
        { id: 2, value: "198.51.100.7", standing: "clean", feeds: 0 },
      ],
    },
  );
  const { rows, quietProducts, quietEntries } = historyRows(o, now);
  expect(rows.map((r) => [r.name, r.open])).toEqual([
    ["Quiet", true],
    ["2001:db8:40::7", false],
    ["Caddy", false],
  ]);
  expect(quietProducts.map((p) => p.name)).toEqual(["Old", "Never"]);
  expect(quietEntries.map((w) => w.id)).toEqual([2]);
});

test("open rows by most urgent level, its latest start first, then name", () => {
  expect(
    rowNames(
      data(
        {
          muted: [open("now", 1, true)],
          watch: [open("watch", 1)],
          nofix: [open("nofix", 1), open("watch", 30)],
          soon: [open("soon", 1)],
          "now b": [open("now", 5)],
          "now a": [open("now", 5)],
          // The row counts from the level's first day.
          "now old": [open("now", 1), open("now", 60)],
          "closed old": [closed(20, 15)],
          "closed new": [closed(29, 2)],
        },
        {
          listings: [
            listing("203.0.113.14", 3),
            listing("203.0.113.15", 2, null, { muted: true }),
          ],
          ended: [listing("198.51.100.7", 10, 8)],
        },
      ),
    ),
  ).toEqual([
    "203.0.113.14",
    "now a",
    "now b",
    "now old",
    "soon",
    "nofix",
    "watch",
    "muted",
    "203.0.113.15",
    "closed new",
    "198.51.100.7",
    "closed old",
  ]);
});

test("listings of one subject make one row", () => {
  const { rows } = historyRows(
    data(
      {},
      { listings: [listing("203.0.113.14", 3), listing("203.0.113.14", 5)] },
    ),
    now,
  );
  expect(rows).toHaveLength(1);
  expect(rows[0].spans).toEqual([{ level: "now", from: daysAgo(5), to: null }]);
});

test("the axis names the weeks before today, every second one optional", () => {
  const { container } = render(
    <History rows={historyRows(overview(), now).rows} now={now} />,
  );
  expect(
    [...container.querySelectorAll(".axis span")].map((s) => [
      s.textContent,
      s.className,
    ]),
  ).toEqual([
    ["1 Dec", ""],
    ["8 Dec", "axis-late"],
    ["15 Dec", ""],
    ["22 Dec", "axis-late"],
    ["today", "axis-now"],
  ]);
  expect(container.querySelectorAll(".xgrid")).toHaveLength(5);
});

test("without a row a sentence stands in for the chart", () => {
  const { container } = render(<History rows={[]} now={now} />);
  expect(container).toHaveTextContent(/^Nothing was open in these 30 days\.$/);
  expect(container.querySelector(".axis")).toBeNull();
});

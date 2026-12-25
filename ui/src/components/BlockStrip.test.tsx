import { render, screen } from "@testing-library/react";

import type { EntryRow, NetworkRow } from "../api/types";
import { BlockStrip } from "./BlockStrip";

const prefix = "198.51.96.0/19";

function network(over: Partial<NetworkRow> = {}): NetworkRow {
  return {
    prefix,
    asn: 64511,
    asName: "Example Cloud",
    listed: 9,
    own: 0,
    drop: "",
    entries: [1],
    first: "198.51.96.0",
    last: "198.51.127.255",
    size: 8192,
    cells: [0, 1, 8, 0],
    marks: [],
    trend: [],
    partial: false,
    inside: [],
    ...over,
  };
}

function entry(addresses: Partial<EntryRow["addresses"][number]>[]): EntryRow {
  return {
    id: 1,
    kind: "domain",
    value: "example.org",
    label: "",
    addresses: addresses.map((a) => ({
      address: "198.51.100.20",
      since: "2026-12-01T00:00:00Z",
      drop: "",
      network: prefix,
      near: null,
      hood: "",
      ...a,
    })),
    earlier: [],
    error: "",
    lastChecked: null,
    listings: [],
    past: [],
    cleanSince: null,
  };
}

test("a part is the brighter the more is listed in it", () => {
  render(<BlockStrip n={network()} e={entry([])} />);
  const parts = [...screen.getByRole("img").children] as HTMLElement[];
  expect(parts).toHaveLength(4);
  expect(parts[0].style.getPropertyValue("--lit")).toBe("");
  expect(Number(parts[1].style.getPropertyValue("--lit"))).toBeCloseTo(0.27);
  expect(Number(parts[2].style.getPropertyValue("--lit"))).toBeCloseTo(0.9);
  expect(parts[0]).not.toHaveAttribute("title");
  expect(parts[2]).toHaveAttribute("title", "8 listed");
  expect(screen.getByText("198.51.96.0")).toBeInTheDocument();
  expect(screen.getByText("198.51.127.255")).toBeInTheDocument();
});

test("ours is framed over its whole run, a listing of ours is red", () => {
  render(
    <BlockStrip
      n={network({
        marks: [
          { from: 1, to: 2, listed: false },
          { from: 2, to: 2, listed: true },
        ],
      })}
      e={entry([])}
    />,
  );
  const parts = [...screen.getByRole("img").children] as HTMLElement[];
  expect(parts.map((p) => p.className)).toEqual([
    "",
    "ours",
    "ours struck",
    "",
  ]);
  // Ours and red are the colour of the part, not a shade of grey.
  expect(parts[1].style.getPropertyValue("--lit")).toBe("");
  expect(parts[2].style.getPropertyValue("--lit")).toBe("");
  expect(parts[1]).toHaveAttribute("title", "Yours, 1 listed");
  // The colour has its key, also without a sentence about the neighbours.
  expect(screen.getByTitle("You")).toHaveClass("blk-key");
});

test("a strip with nothing of ours in it has no key", () => {
  render(<BlockStrip n={network()} e={entry([])} />);
  expect(screen.queryByTitle("You")).toBeNull();
});

test("says how many are next to the entry's addresses in this network", () => {
  render(
    <BlockStrip
      n={network()}
      e={entry([
        { near: 1234, hood: "198.51.100.0/24" },
        // A second address in the same neighbourhood is the same neighbours.
        { address: "198.51.100.21", near: 1234, hood: "198.51.100.0/24" },
        { address: "198.51.120.1", near: 0, hood: "198.51.120.0/24" },
        // Not counted, and one in another network.
        { address: "198.51.99.1" },
        { address: "203.0.113.1", network: "203.0.113.0/24", near: 5 },
      ])}
    />,
  );
  expect(
    screen.getByText(
      "1,234 of them next to you, in 198.51.100.0/24; None of them in 198.51.120.0/24",
    ),
  ).toBeInTheDocument();
});

test("an IPv6 network has no strip, only who is next door", () => {
  const six = network({ prefix: "2001:db8::/32", size: null });
  const { container, rerender } = render(
    <BlockStrip
      n={six}
      e={entry([{ network: six.prefix, near: 2, hood: "2001:db8::/48" }])}
    />,
  );
  expect(screen.queryByRole("img")).toBeNull();
  expect(container).toHaveTextContent(
    /^2 of them next to you, in 2001:db8::\/48$/,
  );
  rerender(<BlockStrip n={six} e={entry([])} />);
  expect(container).toBeEmptyDOMElement();
});

test("a network whose parts were not counted has no strip", () => {
  const { container } = render(
    <BlockStrip n={network({ cells: [] })} e={entry([])} />,
  );
  expect(container).toBeEmptyDOMElement();
});

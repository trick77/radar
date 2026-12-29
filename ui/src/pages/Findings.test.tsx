import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { getFindings } from "../api/client";
import type {
  FindingList,
  FindingRow,
  ListingFeed,
  ListingRow,
  Overview,
} from "../api/types";
import { FindingsTable } from "../components/FindingsTable";
import type { ApiState } from "../data";
import { sep, useLocation } from "../router";
import {
  bazarrFinding,
  finding,
  hoursAgo,
  overview,
  product,
  running,
} from "../test/fixtures";
import {
  epssText,
  FindingsPage,
  findingsUrl,
  paramsFrom,
  searchDelayMs,
} from "./Findings";

vi.mock("../api/client", () => ({
  getFindings: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getFindingsMock = vi.mocked(getFindings);

function ov(data: Overview | undefined = overview()): ApiState<Overview> {
  return { data, error: undefined, loading: false, reload: vi.fn() };
}

function feed(name: string): ListingFeed {
  return {
    feed: name,
    detail: "",
    firstSeen: hoursAgo(60),
    lastSeen: hoursAgo(0.2),
    goneAt: null,
  };
}

function listing(over: Partial<ListingRow> = {}): ListingRow {
  return {
    id: 1,
    subject: "198.51.100.80",
    names: ["mail.example.net"],
    entryIds: [1],
    feeds: [feed("blocklist_de"), feed("cins")],
    firstSeen: hoursAgo(60),
    lastSeen: hoursAgo(0.2),
    resolvedAt: null,
    muted: false,
    muteToken: "tok",
    network: null,
    ...over,
  };
}

function show(findings: FindingRow[], search = "") {
  getFindingsMock.mockResolvedValue({ findings });
  window.history.replaceState(null, "", `/findings${search}`);
  return render(
    <FindingsPage query={new URLSearchParams(search)} overview={ov()} />,
  );
}

afterEach(() => {
  getFindingsMock.mockReset();
  window.history.replaceState(null, "", "/");
});

test("query params round trip", () => {
  const p = paramsFrom(
    new URLSearchParams("type=listing&level=soon&product=php&q=sql&resolved=1"),
  );
  expect(p).toEqual({
    type: "listing",
    level: "soon",
    product: "php",
    q: "sql",
    resolved: true,
  });
  expect(findingsUrl(p)).toBe(
    "/findings?type=listing&level=soon&product=php&q=sql&resolved=1",
  );
  expect(paramsFrom(new URLSearchParams("type=bogus")).type).toBeUndefined();
  expect(paramsFrom(new URLSearchParams("level=bogus")).level).toBeUndefined();
  expect(epssText(0.8612)).toBe(`86.1${String.fromCharCode(0xa0)}%`);
});

test("renders a finding row and opens the vuln on a row click", async () => {
  show([finding()]);
  expect(
    await screen.findByRole("link", {
      name: "Memory corruption in stream filters",
    }),
  ).toHaveAttribute("href", "/v/CVE-2026-1");
  expect(screen.getByText("8.3.36")).toBeInTheDocument();
  expect(screen.getByText("no login")).toBeInTheDocument();
  fireEvent.click(screen.getByText("43 days"));
  expect(window.location.pathname).toBe("/v/CVE-2026-1");
});

test("a finding nobody described is named by its ID, once", async () => {
  const inside = { component: "zlib", version: "1.2.13", running: "8.3.30" };
  const bare = finding({ ...inside, summary: "" });
  const { container, unmount } = show([bare]);
  await screen.findByRole("link", { name: "CVE-2026-1" });
  const head = (c: HTMLElement) =>
    [...c.querySelectorAll(".cell-head")].map((e) => e.textContent);
  expect(head(container)).toEqual(["CVE-2026-1"]);
  unmount();
  // On a product's page the row says which component, with or without a text.
  const table = render(
    <FindingsTable
      findings={[bare, finding({ ...inside, id: 2, summary: "Heap leak" })]}
      showProduct={false}
      empty=""
    />,
  );
  expect(head(table.container)).toEqual([
    "CVE-2026-1zlib 1.2.13 in 8.3.30",
    `Heap leakCVE-2026-1${sep}zlib 1.2.13 in 8.3.30`,
  ]);
});

test("filters write the URL query", async () => {
  show([finding()], "?level=now");
  expect(getFindingsMock).toHaveBeenCalledWith({
    level: "now",
    product: undefined,
    q: undefined,
    resolved: false,
  });
  await screen.findByText("43 days");
  fireEvent.click(screen.getByRole("button", { name: /Patch soon/ }));
  expect(window.location.search).toBe("?level=soon");
  fireEvent.change(screen.getByRole("combobox", { name: "Product" }), {
    target: { value: "php" },
  });
  expect(window.location.search).toBe("?level=now&product=php");
  fireEvent.click(screen.getByRole("checkbox", { name: "Show resolved" }));
  expect(window.location.search).toBe("?level=now&resolved=1");
});

test("no fix yet filters by action and badges each row by action", async () => {
  show([bazarrFinding()], "?level=nofix");
  await screen.findByText("Path traversal in subtitle upload");
  expect(screen.getByRole("button", { name: /^No fix yet/ })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  // The row's level is now; its action says there is nothing to patch to.
  expect(screen.getByText("No fix yet", { selector: "td .do" })).toHaveClass(
    "do-nofix",
  );
  expect(screen.queryByText("Patch now", { selector: ".do" })).toBeNull();
});

test("listings stand after the now findings, as the hub sorts them", async () => {
  getFindingsMock.mockResolvedValue({
    findings: [
      finding(),
      finding({ id: 9, summary: "Later one", level: "soon", action: "soon" }),
    ],
    listings: [
      listing({ id: 1 }),
      listing({ id: 2, subject: "203.0.113.128/25" }),
    ],
  });
  render(<FindingsPage query={new URLSearchParams()} overview={ov()} />);
  await screen.findByText("198.51.100.80");
  const rows = screen.getAllByRole("row").slice(1);
  expect(rows).toHaveLength(4);
  expect(rows[0]).toHaveTextContent("Memory corruption in stream filters");
  expect(rows[1]).toHaveTextContent("Act now");
  expect(rows[1]).toHaveTextContent("Address is listed");
  expect(rows[1]).toHaveTextContent("on 2 feeds: blocklist.de, CINS Army");
  expect(rows[1]).toHaveTextContent("198.51.100.80");
  expect(rows[1]).toHaveTextContent("mail.example.net");
  expect(within(rows[1]).getByText("2 feeds")).toHaveClass("pill-hot");
  expect(rows[1]).not.toHaveClass("quiet");
  expect(rows[2]).toHaveTextContent("Subnet is listed");
  expect(rows[3]).toHaveTextContent("Later one");
  fireEvent.click(within(rows[2]).getByText("Subnet is listed"));
  expect(window.location.pathname).toBe("/network");
});

test("muted and resolved listings are quiet", async () => {
  getFindingsMock.mockResolvedValue({
    findings: [],
    listings: [
      listing({ id: 1, subject: "198.51.100.1", muted: true }),
      listing({ id: 2, subject: "198.51.100.2", resolvedAt: hoursAgo(1) }),
    ],
  });
  render(
    <FindingsPage query={new URLSearchParams("resolved=1")} overview={ov()} />,
  );
  expect((await screen.findByText("198.51.100.1")).closest("tr")).toHaveClass(
    "quiet",
  );
  const resolved = screen.getByText("198.51.100.2").closest("tr");
  expect(resolved).toHaveClass("quiet");
  expect(resolved).toHaveTextContent("Address was listed");
  expect(screen.queryByText(/^Nothing open/)).toBeNull();
});

function Routed() {
  const { search } = useLocation();
  return <FindingsPage query={new URLSearchParams(search)} overview={ov()} />;
}

test("the type filter asks for one type and lives in the URL", async () => {
  getFindingsMock.mockResolvedValue({
    findings: [finding()],
    listings: [listing()],
  });
  window.history.replaceState(null, "", "/findings?q=net");
  render(<Routed />);
  await screen.findByText("198.51.100.80");
  const type = within(screen.getByRole("group", { name: "Type" }));
  expect(type.getByRole("button", { name: "All" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  fireEvent.click(type.getByRole("button", { name: "Listing" }));
  expect(window.location.search).toBe("?type=listing&q=net");
  await waitFor(() =>
    expect(getFindingsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ type: "listing", q: "net" }),
    ),
  );
  expect(screen.getByText("198.51.100.80")).toBeInTheDocument();
  expect(screen.queryByText("43 days")).toBeNull();

  fireEvent.click(type.getByRole("button", { name: "Vulnerability" }));
  expect(window.location.search).toBe("?type=vulnerability&q=net");
  expect(await screen.findByText("43 days")).toBeInTheDocument();
  expect(screen.queryByText("198.51.100.80")).toBeNull();

  fireEvent.click(type.getByRole("button", { name: "All" }));
  expect(window.location.search).toBe("?q=net");
});

test("switching the type shows no empty result before the answer", async () => {
  getFindingsMock.mockResolvedValueOnce({ findings: [finding()] });
  window.history.replaceState(null, "", "/findings?type=vulnerability");
  render(<Routed />);
  await screen.findByText("43 days");
  let answer: (list: FindingList) => void = () => {};
  getFindingsMock.mockReturnValue(
    new Promise((resolve) => {
      answer = resolve;
    }),
  );
  fireEvent.click(screen.getByRole("button", { name: "Listing" }));
  expect(screen.queryByText("43 days")).toBeNull();
  expect(screen.queryByText("No findings match these filters.")).toBeNull();
  // A hub that does not know listings sends none.
  answer({ findings: [] });
  expect(
    await screen.findByText("No findings match these filters."),
  ).toBeInTheDocument();
});

test("search is debounced", async () => {
  vi.useFakeTimers();
  try {
    show([]);
    const box = screen.getByRole("searchbox", { name: "Search findings" });
    fireEvent.change(box, { target: { value: "sq" } });
    fireEvent.change(box, { target: { value: "sql " } });
    expect(window.location.search).toBe("");
    act(() => {
      vi.advanceTimersByTime(searchDelayMs);
    });
    expect(window.location.search).toBe("?q=sql");
  } finally {
    vi.useRealTimers();
  }
});

test.each([
  [false, "Nothing open. Radar is watching 1 products."],
  [true, "Nothing found yet, a running version is still being checked."],
])("nothing open, a version pending %s", async (pending, text) => {
  getFindingsMock.mockResolvedValue({ findings: [] });
  const data = overview({
    products: [
      product({ running: [running(), running({ version: "8.4.1", pending })] }),
    ],
  });
  render(<FindingsPage query={new URLSearchParams()} overview={ov(data)} />);
  expect(await screen.findByText(text)).toBeInTheDocument();
});

test("empty filters, an error with retry", async () => {
  const { unmount } = show([], "?q=zzz");
  expect(
    await screen.findByText("No findings match these filters."),
  ).toBeInTheDocument();
  unmount();

  getFindingsMock.mockRejectedValue(new Error("offline"));
  render(<FindingsPage query={new URLSearchParams()} overview={ov()} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
  getFindingsMock.mockResolvedValue({ findings: [finding()] });
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("43 days")).toBeInTheDocument();
});

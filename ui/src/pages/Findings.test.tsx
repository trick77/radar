import { act, fireEvent, render, screen } from "@testing-library/react";

import { getFindings } from "../api/client";
import type { FindingRow, Overview } from "../api/types";
import type { ApiState } from "../data";
import { bazarrFinding, finding, hoursAgo, overview } from "../test/fixtures";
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
    new URLSearchParams("level=soon&product=php&q=sql&resolved=1"),
  );
  expect(p).toEqual({
    level: "soon",
    product: "php",
    q: "sql",
    resolved: true,
  });
  expect(findingsUrl(p)).toBe(
    "/findings?level=soon&product=php&q=sql&resolved=1",
  );
  expect(paramsFrom(new URLSearchParams("level=bogus")).level).toBeUndefined();
  expect(findingsUrl({})).toBe("/findings");
  expect(epssText(null)).toBe("—");
  expect(epssText(0.8612)).toBe(`86.1${String.fromCharCode(0xa0)}%`);
});

test("renders a finding row with every column", async () => {
  show([
    finding(),
    finding({
      id: 2,
      vulnId: "CVE-2026-2",
      summary: "",
      component: "tomcat",
      version: "10.1.33",
      fixedIn: "",
      needs: "",
      signals: { ...finding().signals, epss: null },
      resolvedAt: hoursAgo(5),
    }),
  ]);
  expect(
    await screen.findByRole("link", {
      name: "Memory corruption in stream filters",
    }),
  ).toHaveAttribute("href", "/v/CVE-2026-1");
  expect(screen.getByText("→ 8.3.36")).toBeInTheDocument();
  expect(screen.getByText("43 days")).toBeInTheDocument();
  expect(screen.getByText("no login")).toBeInTheDocument();
  expect(screen.getByText("tomcat")).toBeInTheDocument();
  expect(screen.getByText("no fix yet")).toBeInTheDocument();
  expect(screen.getByText("resolved")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "CVE-2026-2" })).toBeInTheDocument();
  expect(document.title).toBe(
    `Radar${String.fromCharCode(0x2002)}·${String.fromCharCode(0x2002)}Findings`,
  );

  fireEvent.click(screen.getByText("43 days"));
  expect(window.location.pathname).toBe("/v/CVE-2026-1");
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
  expect(screen.getByRole("button", { name: /Patch now/ })).toHaveAttribute(
    "aria-pressed",
    "true",
  );

  fireEvent.click(screen.getByRole("button", { name: /Patch soon/ }));
  expect(window.location.search).toBe("?level=soon");
  fireEvent.click(screen.getByRole("button", { name: "All" }));
  expect(window.location.search).toBe("");

  fireEvent.change(screen.getByRole("combobox", { name: "Product" }), {
    target: { value: "php" },
  });
  expect(window.location.search).toBe("?level=now&product=php");

  fireEvent.click(screen.getByRole("checkbox", { name: "Show resolved" }));
  expect(window.location.search).toBe("?level=now&resolved=1");
});

test("no fix yet filters by action and badges each row by action", async () => {
  show([bazarrFinding()], "?level=nofix");
  expect(getFindingsMock).toHaveBeenCalledWith({
    level: "nofix",
    product: undefined,
    q: undefined,
    resolved: false,
  });
  await screen.findByText("Path traversal in subtitle upload");
  const chips = screen
    .getAllByRole("button")
    .map((b) => b.textContent)
    .filter((t) => t !== "");
  // Each chip carries its overview count.
  expect(chips.slice(0, 5)).toEqual([
    "All",
    "Patch now1",
    "Patch soon2",
    "No fix yet0",
    "Watch0",
  ]);
  expect(screen.getByRole("button", { name: /^No fix yet/ })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  // The row's level is now; its action says there is nothing to patch to.
  expect(screen.getByText("No fix yet", { selector: "td .do" })).toHaveClass(
    "do-nofix",
  );
  expect(screen.queryByText("Patch now", { selector: ".do" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /^Watch/ }));
  expect(window.location.search).toBe("?level=watch");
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

test("empty states", async () => {
  const { unmount } = show([]);
  expect(
    await screen.findByText("Nothing open. Radar is watching 1 products."),
  ).toBeInTheDocument();
  unmount();
  show([], "?q=zzz");
  expect(
    await screen.findByText("No findings match these filters."),
  ).toBeInTheDocument();
});

test("an error shows a retry, skeletons while loading", async () => {
  getFindingsMock.mockReturnValue(new Promise(() => {}));
  const { container, unmount } = render(
    <FindingsPage query={new URLSearchParams()} overview={ov(undefined)} />,
  );
  expect(container.querySelectorAll(".skeleton-row")).toHaveLength(6);
  unmount();

  getFindingsMock.mockRejectedValue(new Error("offline"));
  render(<FindingsPage query={new URLSearchParams()} overview={ov()} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
  getFindingsMock.mockResolvedValue({ findings: [finding()] });
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("43 days")).toBeInTheDocument();
});

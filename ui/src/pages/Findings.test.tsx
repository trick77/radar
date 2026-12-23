import { act, fireEvent, render, screen } from "@testing-library/react";

import { getFindings } from "../api/client";
import type { FindingRow, Overview } from "../api/types";
import type { ApiState } from "../data";
import {
  bazarrFinding,
  finding,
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

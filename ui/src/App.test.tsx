import { act, render, screen, waitFor } from "@testing-library/react";

import { App } from "./App";
import { getFindings, getOverview, me } from "./api/client";
import { navigate } from "./router";
import { overview } from "./test/fixtures";

vi.mock("./api/client", () => ({
  getOverview: vi.fn(),
  getFindings: vi.fn(),
  getProduct: vi.fn(() => new Promise(() => {})),
  getVuln: vi.fn(() => new Promise(() => {})),
  getMute: vi.fn(() => new Promise(() => {})),
  getNetwork: vi.fn(() => new Promise(() => {})),
  getAddress: vi.fn(() => new Promise(() => {})),
  me: vi.fn(() => Promise.resolve({ name: "admin token" })),
  subscribe: vi.fn(() => () => {}),
}));

beforeEach(() => {
  vi.mocked(getOverview).mockResolvedValue(overview());
  vi.mocked(getFindings).mockResolvedValue({ findings: [] });
});

afterEach(() => {
  window.history.replaceState(null, "", "/");
});

test("renders the header and routes to each page", async () => {
  render(<App />);
  expect(await screen.findByText(/^Checked/)).toBeInTheDocument();
  expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument();
  expect(document.title).toBe("Radar");
  expect(await screen.findByText("admin token")).toBeInTheDocument();

  act(() => navigate("/findings"));
  expect(
    await screen.findByText("Nothing open. Radar is watching 1 products."),
  ).toBeInTheDocument();

  const pages: [string, string][] = [
    ["/software", "One upgrade to do now"],
    ["/network", "Network"],
    ["/a/203.0.113.128-25", "203.0.113.128/25"],
    ["/p/php", "php"],
    ["/v/CVE-2026-1", "CVE-2026-1"],
    ["/m/tok", "Mute a finding"],
    ["/nope", "Page not found"],
  ];
  for (const [path, heading] of pages) {
    act(() => navigate(path));
    expect(screen.getByRole("heading", { name: heading })).toBeInTheDocument();
  }
});

test("keeps sign-out in the header when me fails", async () => {
  vi.mocked(me).mockRejectedValueOnce(new Error("boom"));
  render(<App />);
  await screen.findByText(/^Checked/);
  await waitFor(() => expect(me).toHaveBeenCalled());
  expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
  expect(screen.queryByText("admin token")).toBeNull();
});

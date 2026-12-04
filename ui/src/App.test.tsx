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

test("renders the header and the overview", async () => {
  render(<App />);
  expect(screen.getByRole("banner")).toHaveTextContent("Radar");
  expect(screen.getByRole("main")).toBeInTheDocument();
  expect(await screen.findByText("1 of 1 sources ok")).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: /Products/ })).toBeInTheDocument();
  expect(await screen.findByText("admin token")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
});

test("routes to each page", async () => {
  render(<App />);
  await screen.findByText("1 of 1 sources ok");

  act(() => navigate("/findings"));
  expect(
    await screen.findByText("Nothing open. Radar is watching 1 products."),
  ).toBeInTheDocument();

  act(() => navigate("/p/php"));
  expect(screen.getByRole("heading", { name: "php" })).toBeInTheDocument();

  act(() => navigate("/v/CVE-2026-1"));
  expect(
    screen.getByRole("heading", { name: "CVE-2026-1" }),
  ).toBeInTheDocument();

  act(() => navigate("/m/tok"));
  expect(
    screen.getByRole("heading", { name: "Mute a finding" }),
  ).toBeInTheDocument();

  act(() => navigate("/nope"));
  expect(
    screen.getByRole("heading", { name: "Page not found" }),
  ).toBeInTheDocument();
});

test("keeps sign-out in the header when me fails", async () => {
  vi.mocked(me).mockRejectedValueOnce(new Error("boom"));
  render(<App />);
  await screen.findByText("1 of 1 sources ok");
  await waitFor(() => expect(me).toHaveBeenCalled());
  expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
  expect(screen.queryByText("admin token")).toBeNull();
});

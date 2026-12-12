import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { getHosts } from "../api/client";
import { host, hoursAgo } from "../test/fixtures";
import { HostsPage } from "./Hosts";

vi.mock("../api/client", () => ({
  getHosts: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getHostsMock = vi.mocked(getHosts);
const ensp = String.fromCharCode(0x2002);

afterEach(() => {
  getHostsMock.mockReset();
  window.history.replaceState(null, "", "/");
});

const rowOf = (name: string) =>
  within(screen.getByRole("link", { name }).closest("tr")!);

test("lists hosts with state, last report, agent, OS and images", async () => {
  getHostsMock.mockResolvedValue({
    hosts: [
      host({ name: "web 1", images: 5, assigned: 3 }),
      host({
        name: "db1",
        state: "stale",
        lastSeen: hoursAgo(3),
        error: "podman socket: permission denied",
      }),
    ],
  });
  render(<HostsPage />);
  await waitFor(() => expect(document.title).toBe(`Radar${ensp}·${ensp}Hosts`));
  expect(await screen.findByRole("link", { name: "web 1" })).toHaveAttribute(
    "href",
    "/h/web%201",
  );
  const w = rowOf("web 1");
  expect(await w.findByText("12 min ago")).toBeInTheDocument();
  expect(w.getByText("debian 12 · amd64")).toBeInTheDocument();
  expect(w.getByText("3 of 5 assigned")).toBeInTheDocument();
  expect(rowOf("db1").getByText("silent")).toHaveClass("warn-t");
  expect(rowOf("db1").getByText("collection error")).toBeInTheDocument();

  fireEvent.click(w.getByText("reporting"));
  expect(window.location.pathname).toBe("/h/web%201");
});

test("no hosts says how to enrol one", async () => {
  getHostsMock.mockResolvedValue({ hosts: [] });
  render(<HostsPage />);
  expect(await screen.findByText(/No hosts enrolled/)).toBeInTheDocument();
});

test("a failed load offers a retry", async () => {
  getHostsMock.mockRejectedValue(new Error("offline"));
  render(<HostsPage />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
  getHostsMock.mockResolvedValue({ hosts: [host()] });
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByRole("link", { name: "web1" })).toBeInTheDocument();
});

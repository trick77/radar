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

function rowOf(name: string): HTMLElement {
  return screen.getByRole("link", { name }).closest("tr")!;
}

test("lists hosts with state, last report, agent, OS and images", async () => {
  getHostsMock.mockResolvedValue({
    hosts: [
      host({ name: "web1", reportedName: "web1.lan", images: 5, assigned: 3 }),
      host({
        name: "db1",
        reportedName: "db1",
        state: "stale",
        lastSeen: hoursAgo(3),
        error: "podman socket: permission denied",
      }),
      host({ name: "gone", state: "dropped", lastSeen: hoursAgo(24 * 9) }),
      host({
        name: "old1",
        reportedName: "",
        state: "never",
        lastSeen: null,
        agentVersion: "",
        os: "",
        arch: "",
        images: 0,
        assigned: 0,
        unassigned: 0,
      }),
    ],
  });
  render(<HostsPage />);
  expect(screen.getByRole("heading", { name: "Hosts" })).toBeInTheDocument();
  await waitFor(() => expect(document.title).toBe(`Radar${ensp}·${ensp}Hosts`));

  const web1 = await screen.findByRole("link", { name: "web1" });
  expect(web1).toHaveAttribute("href", "/h/web1");
  const w = within(rowOf("web1"));
  expect(w.getByText("web1.lan")).toHaveClass("l2");
  expect(w.getByText("reporting")).toHaveClass("text-muted");
  expect(await w.findByText("12 min ago")).toBeInTheDocument();
  expect(w.getByText("0.3.0")).toBeInTheDocument();
  expect(w.getByText("debian 12 · amd64")).toBeInTheDocument();
  expect(w.getByText("3 of 5 assigned")).toBeInTheDocument();

  const d = within(rowOf("db1"));
  expect(d.getByText("silent")).toHaveClass("warn-t");
  expect(d.getByText("collection error")).toHaveClass("warn-t", "l2");
  // The reported name equals the name: no second line.
  expect(rowOf("db1").querySelector(".cell-head .l2")).toBeNull();

  expect(within(rowOf("gone")).getByText("dropped")).toHaveClass("warn-t");

  const o = within(rowOf("old1"));
  expect(o.getByText("never reported")).toHaveClass("text-faint");
  expect(o.getByText("never")).toHaveClass("text-faint");
  expect(o.queryByText(/assigned/)).toBeNull();
  expect(o.getAllByText("—")).toHaveLength(3);
});

test("a row click opens the host", async () => {
  getHostsMock.mockResolvedValue({ hosts: [host({ name: "web 1" })] });
  render(<HostsPage />);
  await screen.findByRole("link", { name: "web 1" });
  fireEvent.click(screen.getByText("reporting"));
  expect(window.location.pathname).toBe("/h/web%201");
});

test("no hosts says how to enrol one", async () => {
  getHostsMock.mockResolvedValue({ hosts: [] });
  render(<HostsPage />);
  expect(await screen.findByText(/No hosts enrolled/)).toBeInTheDocument();
  expect(screen.getByText("radar host add <name>")).toHaveClass("code");
});

test("a failed load offers a retry", async () => {
  getHostsMock.mockRejectedValue(new Error("offline"));
  render(<HostsPage />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
  getHostsMock.mockResolvedValue({ hosts: [host()] });
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByRole("link", { name: "web1" })).toBeInTheDocument();
  expect(screen.queryByRole("alert")).toBeNull();
});

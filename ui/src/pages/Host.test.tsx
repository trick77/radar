import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { getHost } from "../api/client";
import type { HostDetail, HostImageRow } from "../api/types";
import { host, hostImage } from "../test/fixtures";
import { HostPage } from "./Host";

vi.mock("../api/client", () => ({
  getHost: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getHostMock = vi.mocked(getHost);
const ensp = String.fromCharCode(0x2002);

function detail(over: Partial<HostDetail> = {}): HostDetail {
  return {
    host: host(),
    images: [
      hostImage(),
      hostImage({
        container: "litellm-edge",
        image: "ghcr.io/berriai/litellm:latest",
        digest: "",
        version: "",
        status: "version-unknown",
      }),
      hostImage({
        container: "pg",
        runtime: "podman",
        image: "docker.io/library/postgres:17.2",
        version: "",
        product: null,
        status: "unassigned",
      }),
    ],
    packages: [],
    ...over,
  };
}

afterEach(() => {
  getHostMock.mockReset();
  window.history.replaceState(null, "", "/");
});

function rowOf(text: string): HTMLElement {
  return screen.getByText(text).closest("tr")!;
}

test("header, meta and the three image statuses", async () => {
  getHostMock.mockResolvedValue(detail());
  render(<HostPage id="web1" />);
  expect(screen.getByRole("heading", { name: "web1" })).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Hosts" })).toHaveAttribute(
    "href",
    "/hosts",
  );

  expect(await screen.findByText("reporting")).toBeInTheDocument();
  expect(getHostMock).toHaveBeenCalledWith("web1");
  await waitFor(() => expect(document.title).toBe(`Radar${ensp}·${ensp}web1`));
  // A relative time settles one render after the data: RelTime renders with
  // the clock as last read and refreshes it once subscribed.
  await waitFor(() =>
    expect(screen.getByText("reporting").closest(".l2")).toHaveTextContent(
      "reporting · last report 12 min ago · agent 0.3.0 · debian 12 · amd64",
    ),
  );
  expect(screen.queryByRole("status")).toBeNull();
  expect(
    screen.getByRole("heading", { name: /Containers/ }),
  ).toBeInTheDocument();

  const a = within(rowOf("ghcr.io/berriai/litellm:v1.98.1"));
  expect(a.getByText("docker")).toHaveClass("l2");
  expect(a.getByText("sha256:4f7c2a9e1b3d")).toBeInTheDocument();
  expect(a.getByRole("link", { name: "LiteLLM" })).toHaveAttribute(
    "href",
    "/p/litellm",
  );
  expect(a.getByText("1.98.1")).toBeInTheDocument();

  const u = within(rowOf("ghcr.io/berriai/litellm:latest"));
  expect(u.getByText("version unknown")).toHaveClass("warn-t");
  expect(u.queryByText(/^sha256:/)).toBeNull();

  const n = within(rowOf("docker.io/library/postgres:17.2"));
  expect(n.getByText("not assigned")).toHaveClass("text-faint");
  expect(n.getByText("—")).toBeInTheDocument();
  expect(n.getByText("podman")).toBeInTheDocument();

  expect(screen.queryByRole("heading", { name: /Packages/ })).toBeNull();
});

test("a version not from the tag says where it came from", async () => {
  const img = (
    container: string,
    versionSource: HostImageRow["versionSource"],
  ) =>
    hostImage({
      container,
      image: `ghcr.io/x/${container}:latest`,
      version: "1.2.3",
      versionSource,
    });
  getHostMock.mockResolvedValue(
    detail({
      images: [
        img("by-tag", "tag"),
        img("by-label", "label"),
        img("by-env", "env"),
        img("by-digest", "digest"),
        img("by-none", ""),
      ],
    }),
  );
  render(<HostPage id="web1" />);
  await screen.findByText("by-tag");
  const row = (c: string) => within(rowOf(`ghcr.io/x/${c}:latest`));
  expect(row("by-tag").queryByText(/^from /)).toBeNull();
  expect(row("by-none").queryByText(/^from /)).toBeNull();
  expect(row("by-label").getByText("from label")).toHaveClass("l2");
  expect(row("by-env").getByText("from variable")).toHaveClass("l2");
  expect(row("by-digest").getByText("from digest")).toHaveClass("l2");
  for (const c of ["by-tag", "by-label", "by-env", "by-digest", "by-none"]) {
    expect(row(c).getByText("1.2.3")).toHaveClass("ver");
  }
});

test("a container feeding a further product names it with its version", async () => {
  getHostMock.mockResolvedValue(
    detail({
      images: [
        hostImage({
          container: "wp",
          image: "docker.io/library/wordpress:6.8.3",
          version: "6.8.3",
          versionSource: "tag",
          product: { id: "wordpress", name: "WordPress" },
          also: [
            {
              product: { id: "php", name: "PHP" },
              version: "8.3.37",
              versionSource: "env",
            },
          ],
        }),
        hostImage(),
      ],
    }),
  );
  render(<HostPage id="web1" />);
  await screen.findByText("wp");

  const wp = within(rowOf("docker.io/library/wordpress:6.8.3"));
  const primary = wp.getByRole("link", { name: "WordPress" });
  expect(primary).toHaveAttribute("href", "/p/wordpress");
  expect(wp.getByText("6.8.3")).toHaveClass("ver");
  const php = wp.getByRole("link", { name: "PHP" });
  expect(php).toHaveAttribute("href", "/p/php");
  // The further product sits under the primary, its version on its line.
  const line = php.closest(".l2")!;
  expect(line).toHaveTextContent("PHP 8.3.37 · from variable");
  expect(within(line as HTMLElement).getByText("8.3.37")).toHaveClass("ver");
  expect(
    primary.compareDocumentPosition(php) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();

  const plain = within(rowOf("ghcr.io/berriai/litellm:v1.98.1"));
  expect(plain.getAllByRole("link")).toHaveLength(1);
  expect(plain.queryByText(/from /)).toBeNull();
  expect(
    rowOf("ghcr.io/berriai/litellm:v1.98.1").querySelectorAll(".l2"),
  ).toHaveLength(2);
});

test("a collection error and the packages section", async () => {
  getHostMock.mockResolvedValue(
    detail({
      host: host({
        name: "db1",
        state: "stale",
        error: "podman socket: permission denied",
      }),
      images: [],
      packages: [
        {
          ecosystem: "deb",
          name: "openssl",
          version: "3.0.15",
          product: { id: "openssl", name: "OpenSSL" },
        },
        { ecosystem: "deb", name: "curl", version: "7.88.1", product: null },
      ],
    }),
  );
  render(<HostPage id="db1" />);
  const note = await screen.findByRole("status");
  expect(note).toHaveClass("error-note");
  expect(note).toHaveTextContent(
    "Collection error: podman socket: permission denied",
  );
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText("silent")).toHaveClass("warn-t");
  expect(screen.getByText("No containers reported.")).toBeInTheDocument();

  expect(screen.getByRole("heading", { name: /Packages/ })).toBeInTheDocument();
  const o = within(rowOf("openssl"));
  expect(o.getByText("deb")).toBeInTheDocument();
  expect(o.getByText("3.0.15")).toBeInTheDocument();
  expect(o.getByRole("link", { name: "OpenSSL" })).toHaveAttribute(
    "href",
    "/p/openssl",
  );
  expect(within(rowOf("curl")).getByText("not assigned")).toBeInTheDocument();
});

test("a host that never reported", async () => {
  getHostMock.mockResolvedValue(
    detail({
      host: host({
        name: "old1",
        state: "never",
        lastSeen: null,
        agentVersion: "",
        os: "",
        arch: "",
        images: 0,
        assigned: 0,
        unassigned: 0,
      }),
      images: [],
    }),
  );
  render(<HostPage id="old1" />);
  const state = await screen.findByText("never reported");
  expect(state.closest(".l2")).toHaveTextContent(/^never reported$/);
});

test("an unknown host shows Not found", async () => {
  getHostMock.mockRejectedValue(
    Object.assign(new Error("not found"), { status: 404 }),
  );
  render(<HostPage id="nope" />);
  expect(
    await screen.findByRole("heading", { name: "Not found" }),
  ).toBeInTheDocument();
  expect(document.title).toBe(`Radar${ensp}·${ensp}Not found`);
  expect(screen.getByText(/knows no host by this name/)).toBeInTheDocument();
});

test("a failed load offers a retry", async () => {
  getHostMock.mockRejectedValue(new Error("offline"));
  render(<HostPage id="web1" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
  getHostMock.mockResolvedValue(detail());
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("reporting")).toBeInTheDocument();
});

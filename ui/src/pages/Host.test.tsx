import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { getHost } from "../api/client";
import type { HostDetail } from "../api/types";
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
      hostImage({
        also: [
          {
            product: { id: "php", name: "PHP" },
            version: "8.3.37",
            versionSource: "env",
          },
        ],
      }),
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

const rowOf = (text: string) => within(screen.getByText(text).closest("tr")!);

test("header, meta and the three image statuses", async () => {
  getHostMock.mockResolvedValue(detail());
  render(<HostPage id="web1" />);
  expect(await screen.findByText("reporting")).toBeInTheDocument();
  expect(getHostMock).toHaveBeenCalledWith("web1");
  await waitFor(() => expect(document.title).toBe(`Radar${ensp}·${ensp}web1`));
  // A relative time settles one render after the data.
  await waitFor(() =>
    expect(screen.getByText("reporting").closest(".l2")).toHaveTextContent(
      "reporting · last report 12 min ago · agent 0.3.0 · debian 12 · amd64",
    ),
  );

  const a = rowOf("ghcr.io/berriai/litellm:v1.98.1");
  expect(a.getByRole("link", { name: "LiteLLM" })).toHaveAttribute(
    "href",
    "/p/litellm",
  );
  expect(a.getByText("1.98.1")).toBeInTheDocument();
  // A further product fed by the same container, with its own version.
  expect(a.getByRole("link", { name: "PHP" }).closest(".l2")).toHaveTextContent(
    "PHP 8.3.37 · from variable",
  );

  expect(
    rowOf("ghcr.io/berriai/litellm:latest").getByText("version unknown"),
  ).toHaveClass("warn-t");
  expect(
    rowOf("docker.io/library/postgres:17.2").getByText("not assigned"),
  ).toBeInTheDocument();
});

test("a container's compose project stands after its runtime", async () => {
  getHostMock.mockResolvedValue(
    detail({
      images: [
        hostImage({ container: "loom-db", composeProject: "loom" }),
        hostImage({ container: "standalone" }),
      ],
    }),
  );
  render(<HostPage id="web1" />);
  const project = await screen.findByTitle("Compose project");
  expect(project).toHaveTextContent(/^loom$/);
  expect(project.closest(".l2")).toHaveTextContent(/^docker · loom$/);
  expect(rowOf("loom-db").getByTitle("Compose project")).toBe(project);
  expect(rowOf("standalone").getByText("docker")).toHaveTextContent(/^docker$/);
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
      ],
    }),
  );
  render(<HostPage id="db1" />);
  expect(await screen.findByRole("status")).toHaveTextContent(
    "Collection error: podman socket: permission denied",
  );
  expect(screen.getByText("silent")).toHaveClass("warn-t");
  expect(screen.getByText("No containers reported.")).toBeInTheDocument();
  expect(
    rowOf("openssl").getByRole("link", { name: "OpenSSL" }),
  ).toHaveAttribute("href", "/p/openssl");
});

test("an unknown host shows Not found", async () => {
  getHostMock.mockRejectedValue(
    Object.assign(new Error("not found"), { status: 404 }),
  );
  render(<HostPage id="nope" />);
  expect(
    await screen.findByRole("heading", { name: "Not found" }),
  ).toBeInTheDocument();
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

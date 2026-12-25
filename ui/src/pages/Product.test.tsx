import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { getProduct, setRunning } from "../api/client";
import type { ProductDetail } from "../api/types";
import {
  bazarr,
  bazarrFinding,
  finding,
  hoursAgo,
  ownComponents,
  ownImage,
  product,
  running,
  scanNpmError,
  scanSbomMissing,
} from "../test/fixtures";
import { ProductPage } from "./Product";

vi.mock("../api/client", () => ({
  getProduct: vi.fn(),
  setRunning: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getProductMock = vi.mocked(getProduct);
const setRunningMock = vi.mocked(setRunning);
const ensp = String.fromCharCode(0x2002);

function detail(over: Partial<ProductDetail> = {}): ProductDetail {
  return {
    product: product({
      id: "spring-boot",
      name: "Spring Boot",
      kind: "maven-boot",
      note: "the API",
      running: [
        running({
          version: "3.4.0",
          line: "3.4",
          support: "eol",
          eol: "2025-12-31T00:00:00Z",
          latestInLine: "3.4.13",
          latest: "4.2.0",
          behind: true,
        }),
      ],
      counts: { now: 1, soon: 0, nofix: 0, watch: 2 },
    }),
    components: [
      {
        name: "spring-boot",
        role: "self",
        ecosystem: "",
        packages: ["org.springframework.boot:spring-boot"],
        versions: [{ running: "3.4.0", version: "3.4.0" }],
        counts: { now: 0, soon: 0, nofix: 0, watch: 1 },
      },
      {
        name: "tomcat",
        role: "managed",
        ecosystem: "",
        packages: ["org.apache.tomcat.embed:tomcat-embed-core"],
        versions: [{ running: "3.4.0", version: "10.1.33" }],
        counts: { now: 1, soon: 0, nofix: 0, watch: 1 },
      },
    ],
    lines: [
      {
        line: "3.4",
        latest: "3.4.13",
        eol: "2025-12-31T00:00:00Z",
        support: "eol",
        lts: false,
        running: true,
      },
      {
        line: "3.10",
        latest: "3.10.1",
        eol: "2027-12-31T00:00:00Z",
        support: "supported",
        lts: true,
        running: false,
      },
    ],
    findings: [
      finding({
        id: 7,
        vulnId: "CVE-2025-24813",
        summary: "Partial PUT",
        productId: "spring-boot",
        productName: "Spring Boot",
        component: "tomcat",
        version: "10.1.33",
        running: "3.4.0",
        fixedIn: "10.1.35",
      }),
    ],
    resolved: [
      finding({
        id: 8,
        vulnId: "CVE-2024-1",
        summary: "Old one",
        productId: "spring-boot",
        resolvedAt: hoursAgo(5),
      }),
    ],
    versions: [],
    versionVulns: {},
    exposure: [
      {
        vulnId: "CVE-2025-24813",
        action: "now",
        from: hoursAgo(24 * 43 + 12),
        to: null,
      },
    ],
    hosts: [],
    ...over,
  };
}

afterEach(() => {
  getProductMock.mockReset();
  window.history.replaceState(null, "", "/");
});

test("header, running, lines, components, findings", async () => {
  getProductMock.mockResolvedValue(detail());
  render(<ProductPage id="spring-boot" />);
  expect(
    await screen.findByRole("heading", { name: "Spring Boot" }),
  ).toBeInTheDocument();
  expect(getProductMock).toHaveBeenCalledWith("spring-boot");
  // The title is set in an effect, which may run after the heading is already there.
  await waitFor(() =>
    expect(document.title).toBe(`Radar${ensp}·${ensp}Spring Boot`),
  );
  expect(document.querySelector(".lead")).toHaveTextContent(
    "You run 3.4.0 (set by hand), with 1 open finding. Line 3.4 lost support on 31.12.2025.",
  );
  expect(
    screen.getByRole("img", { name: /^Spring Boot: 1 open finding/ }),
  ).toBeInTheDocument();

  // Lines: newest first, the one in use marked.
  const lineCells = screen
    .getAllByRole("row")
    .map((r) => r.querySelector(".cell-head .ver")?.textContent)
    .filter((t) => t && /^\d+\.\d+$/.test(t));
  expect(lineCells).toEqual(["3.10", "3.4"]);
  expect(screen.getByText("in use: 3.4.0")).toBeInTheDocument();

  expect(screen.getByText("managed dependency")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Partial PUT" })).toHaveAttribute(
    "href",
    "/v/CVE-2025-24813",
  );
  expect(screen.getByText(/tomcat 10\.1\.33 in 3\.4\.0/)).toBeInTheDocument();

  // Recently resolved is collapsed.
  const fold = screen.getByText("Recently resolved").closest("details")!;
  expect(fold).not.toHaveAttribute("open");
  fireEvent.click(within(fold).getByText("Recently resolved"));
  expect(within(fold).getByText("resolved")).toBeInTheDocument();
});

test("a fix only in a prerelease: no fix yet, no upgrade", async () => {
  getProductMock.mockResolvedValue(
    detail({ product: bazarr(), findings: [bazarrFinding()], resolved: [] }),
  );
  render(<ProductPage id="bazarr" />);
  // The finding's badge says its action, not its stored level.
  expect(
    await screen.findByText("No fix yet", { selector: "td .do" }),
  ).toHaveClass("do-nofix");
  expect(screen.queryByText("Patch now", { selector: ".do" })).toBeNull();
  expect(screen.getByText("no stable fix yet").closest("td")).toHaveTextContent(
    "no stable fix yet · 1.6.3-beta.11",
  );
});

test("the intro names only the hosts that report it", async () => {
  const d = detail({
    hosts: [
      { name: "web1", version: "3.4.0", state: "ok" },
      { name: "db1", version: "3.4.0", state: "stale" },
      { name: "old1", version: "3.4.0", state: "dropped" },
      { name: "other", version: "3.5.1", state: "ok" },
    ],
  });
  // The stored count is not what the row claims: only reporting hosts count.
  d.product.running[0].hosts = 7;
  d.product.running[0].reported = true;
  d.product.running[0].manual = false;
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);

  const db1 = await screen.findByRole("link", { name: "db1" });
  expect(db1).toHaveAttribute("href", "/h/db1");
  expect(db1.closest(".lead")).toHaveTextContent(
    "You run 3.4.0 on web1, db1, with 1 open finding.",
  );
  expect(screen.queryByText(/set by hand/)).toBeNull();
  // A dropped host is not named; another version's host is not listed.
  expect(screen.queryByRole("link", { name: "old1" })).toBeNull();
  expect(screen.queryByRole("link", { name: "other" })).toBeNull();
});

test("a line without a support date gets a neutral dot", async () => {
  const [ended, dated] = detail().lines;
  getProductMock.mockResolvedValue(
    detail({ lines: [ended, dated, { ...dated, line: "4.0", eol: null }] }),
  );
  render(<ProductPage id="spring-boot" />);
  const unknown = await screen.findByText("support unknown");
  const dot = (el: Element) => el.closest("td")?.querySelector(".dot");
  expect(dot(unknown)?.className).toBe("dot");
  const known = screen.getByText(/^supported until/);
  expect(dot(known)?.className).not.toBe("dot");
});

test("the first scan running is no all-clear", async () => {
  getProductMock.mockResolvedValue(
    detail({ product: product({ baselined: false }), findings: [] }),
  );
  render(<ProductPage id="php" />);
  expect(
    await screen.findByText("Nothing found yet, the first scan is running."),
  ).toBeInTheDocument();
  expect(document.querySelector(".lead")).toHaveTextContent(
    "first scan running.",
  );
  expect(screen.queryByText("Nothing open against your versions.")).toBeNull();
});

test("a version not judged yet is being checked", async () => {
  const p = product({ running: [running({ pending: true })] });
  getProductMock.mockResolvedValue(detail({ product: p, findings: [] }));
  render(<ProductPage id="php" />);
  expect(
    await screen.findByText(
      "Nothing found yet, a running version is being checked.",
    ),
  ).toBeInTheDocument();
  expect(document.querySelector(".lead")).toHaveTextContent(
    "You run 8.3.30 (set by hand), being checked.",
  );
});

test("the lead sets the newer release as running and loads again", async () => {
  getProductMock.mockResolvedValue(
    detail({ product: product({ running: [running()] }), findings: [] }),
  );
  setRunningMock.mockResolvedValue(detail());
  render(<ProductPage id="php" />);
  fireEvent.click(
    await screen.findByRole("button", { name: "I run this now" }),
  );
  getProductMock.mockResolvedValue(
    detail({ product: product({ running: [] }), findings: [] }),
  );
  fireEvent.click(screen.getByRole("button", { name: "Yes" }));
  expect(await screen.findByText("No running version set.")).toHaveClass(
    "lead",
  );
  expect(setRunningMock.mock.calls).toEqual([["php", "8.3.30", "8.6.0"]]);
});

test("nothing to set in the lead for a version an agent reports", async () => {
  const agent = running({ manual: false, reported: true });
  getProductMock.mockResolvedValue(
    detail({ product: product({ running: [agent] }), findings: [] }),
  );
  render(<ProductPage id="php" />);
  await screen.findByText(/is out/, { selector: ".lead" });
  expect(screen.queryByRole("button", { name: "I run this now" })).toBeNull();
});

test("a newer release with known vulnerabilities is no plain hint", async () => {
  const p = product({
    running: [
      running({ latestCheck: { affected: 3, unknown: 0, complete: true } }),
    ],
  });
  getProductMock.mockResolvedValue(detail({ product: p, findings: [] }));
  render(<ProductPage id="php" />);
  expect(
    await screen.findByText(", with 3 known vulnerabilities of its own"),
  ).toHaveClass("warn-t");
  expect(document.querySelector(".lead")).toHaveTextContent(
    "nothing open. 8.6.0 is out, with 3 known vulnerabilities of its own.",
  );
});

test("an unknown product shows Not found", async () => {
  getProductMock.mockRejectedValue(
    Object.assign(new Error("not found"), { status: 404 }),
  );
  render(<ProductPage id="nope" />);
  expect(
    await screen.findByRole("heading", { name: "Not found" }),
  ).toBeInTheDocument();
  // An effect sets the title, after the heading is there.
  await waitFor(() =>
    expect(document.title).toBe(`Radar${ensp}·${ensp}Not found`),
  );
});

test("a failed load offers a retry", async () => {
  getProductMock.mockRejectedValue(new Error("offline"));
  render(<ProductPage id="php" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
  getProductMock.mockResolvedValue(detail());
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(
    await screen.findByRole("heading", { name: "Spring Boot" }),
  ).toBeInTheDocument();
});

// own is an own image's detail: hundreds of bundled components, no release
// lines, no checked versions.
function own(over: Partial<ProductDetail> = {}): ProductDetail {
  return detail({
    product: ownImage(),
    components: ownComponents(),
    lines: [],
    versions: [],
    findings: [
      finding({
        id: 21,
        vulnId: "GO-2026-1",
        summary: "Request smuggling in golang.org/x/net",
        productId: "trick77-radar",
        productName: "radar",
        component: "golang.org/x/net",
        ecosystem: "Go",
        package: "golang.org/x/net",
        version: "v0.30.0",
        running: "0.9.0",
        fixedIn: "v0.31.0",
      }),
    ],
    resolved: [],
    ...over,
  });
}

const componentNames = (table: HTMLElement) =>
  [...table.querySelectorAll("tbody tr .cell-head > div")].map(
    (d) => d.firstChild?.textContent,
  );

test("an own image: affected components first, the rest folded by ecosystem", async () => {
  getProductMock.mockResolvedValue(own());
  render(<ProductPage id="trick77-radar" />);
  const net = await screen.findByText("golang.org/x/net", {
    selector: ".cell-head > div",
  });
  const table = net.closest("table")!;
  expect(componentNames(table)).toEqual([
    "golang.org/x/net",
    "deb:openssl",
    "stdlib",
    "npm:vite",
    "deb:zlib1g",
    "golang.org/x/crypto",
  ]);
  // A bundled row says its ecosystem, not its package again.
  const row = within(net.closest("tr")!);
  expect(row.getByText("bundled")).toBeInTheDocument();
  expect(row.getByText("Go")).toHaveClass("code");

  const fold = screen
    .getByText("294 more without findings")
    .closest("details")!;
  expect(fold).not.toHaveAttribute("open");
  fireEvent.click(within(fold).getByText("294 more without findings"));
  expect(fold).toHaveAttribute("open");
  const groups = within(fold)
    .getAllByRole("heading", { level: 3 })
    .map((h) => h.textContent);
  expect(groups).toEqual([
    `Go${ensp}·${ensp}209`,
    `npm${ensp}·${ensp}47`,
    `Debian:12${ensp}·${ensp}38`,
  ]);
  const mod = within(fold).getByText("github.com/example/mod007");
  expect(mod.closest("li")).toHaveTextContent(
    "github.com/example/mod007 v1.7.0",
  );
  // The affected ones are not repeated in the fold.
  expect(within(fold).queryByText("golang.org/x/net")).toBeNull();
});

test("an own image's header names image and repo, no release lines", async () => {
  getProductMock.mockResolvedValue(own());
  render(<ProductPage id="trick77-radar" />);
  expect(
    await screen.findByText("ghcr.io/trick77/radar", {
      selector: ".srcline *",
    }),
  ).toBeInTheDocument();
  const repo = screen.getByRole("link", { name: "trick77/radar" });
  expect(repo).toHaveAttribute("href", "https://github.com/trick77/radar");
  expect(repo).toHaveAttribute("target", "_blank");
  expect(repo.getAttribute("rel")).toContain("noreferrer");
  expect(screen.queryByRole("heading", { name: /Release lines/ })).toBeNull();
  // A complete scan says nothing about it.
  expect(screen.queryByRole("list", { name: "Scan state" })).toBeNull();
});

test("npm not read: the note, the findings of what was read", async () => {
  getProductMock.mockResolvedValue(
    own({ product: ownImage({ scan: scanNpmError }) }),
  );
  render(<ProductPage id="trick77-radar" />);
  expect(
    await screen.findByRole("list", { name: "Scan state" }),
  ).toHaveTextContent("npm unknown: package-lock.json: 404 Not Found");
  expect(
    screen.getByRole("link", { name: "Request smuggling in golang.org/x/net" }),
  ).toBeInTheDocument();
});

test("no SBOM and nothing found: never an unqualified all-clear", async () => {
  const scan = {
    complete: false,
    issues: [
      ...scanSbomMissing.issues,
      // The same issue for a second version reads once, with both versions.
      { ...scanSbomMissing.issues[0], version: "0.8.0" },
    ],
  };
  getProductMock.mockResolvedValue(
    own({
      product: ownImage({
        scan,
        level: "clear",
        newest: null,
        counts: { now: 0, soon: 0, nofix: 0, watch: 0 },
      }),
      components: [],
      findings: [],
    }),
  );
  render(<ProductPage id="trick77-radar" />);
  const notes = await screen.findByRole("list", { name: "Scan state" });
  expect(within(notes).getAllByRole("listitem")).toHaveLength(1);
  expect(notes).toHaveTextContent(
    "Contents unknown: no SBOM attestation in the image (0.9.0, 0.8.0)",
  );
  expect(screen.getByText("No contents read yet.")).toBeInTheDocument();
  expect(
    screen.getByText("Nothing open in the contents read so far."),
  ).toBeInTheDocument();
  expect(screen.queryByText("Nothing open against your versions.")).toBeNull();
  expect(document.querySelector(".lead")).toHaveTextContent(
    "You run 0.9.0, nothing found so far.",
  );
});

test("an own image with only clean components says so", async () => {
  getProductMock.mockResolvedValue(
    own({
      components: ownComponents().map((c) => ({
        ...c,
        counts: { now: 0, soon: 0, nofix: 0, watch: 0 },
      })),
      findings: [],
    }),
  );
  render(<ProductPage id="trick77-radar" />);
  expect(
    await screen.findByText("No component with findings."),
  ).toBeInTheDocument();
  expect(screen.getByText("300 more without findings")).toBeInTheDocument();
  expect(
    screen.getByText("Nothing open against your versions."),
  ).toBeInTheDocument();
});

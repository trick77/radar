import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { getProduct } from "../api/client";
import type { ProductDetail } from "../api/types";
import {
  bazarr,
  bazarrFinding,
  finding,
  hoursAgo,
  product,
  running,
} from "../test/fixtures";
import { ProductPage } from "./Product";

vi.mock("../api/client", () => ({
  getProduct: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getProductMock = vi.mocked(getProduct);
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
        packages: ["org.springframework.boot:spring-boot"],
        versions: [{ running: "3.4.0", version: "3.4.0" }],
        counts: { now: 0, soon: 0, nofix: 0, watch: 1 },
      },
      {
        name: "tomcat",
        role: "managed",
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
      {
        line: "3.3",
        latest: "3.3.13",
        eol: "2025-06-30T00:00:00Z",
        support: "eol",
        lts: false,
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
    trend: [{ week: "2026-11-30", now: 1, soon: 0, watch: 2 }],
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
    screen.getByRole("heading", { name: "spring-boot" }),
  ).toBeInTheDocument();

  expect(
    await screen.findByRole("heading", { name: "Spring Boot" }),
  ).toBeInTheDocument();
  expect(getProductMock).toHaveBeenCalledWith("spring-boot");
  // The title is set in an effect, which may run after the heading is already there.
  await waitFor(() =>
    expect(document.title).toBe(`Radar${ensp}·${ensp}Spring Boot`),
  );
  expect(screen.getByText("the API")).toBeInTheDocument();
  expect(screen.getAllByText("Patch now").length).toBeGreaterThan(0);
  expect(document.querySelector(".phead-side")).toHaveTextContent("2watch");

  // Running: support, latest in line, latest, the hint.
  expect(screen.getByText("update available")).toBeInTheDocument();
  expect(screen.getAllByText("4.2.0")).toHaveLength(1);
  // Only the watchlist lists 3.4.0: no host count.
  expect(screen.getByText("line 3.4 · from watchlist")).toBeInTheDocument();
  expect(screen.queryByText(/1 host/)).toBeNull();

  // Lines: newest first, the one in use marked, LTS as a word.
  const lineCells = screen
    .getAllByRole("row")
    .map((r) => r.querySelector(".cell-head .ver")?.textContent)
    .filter((t) => t && /^\d+\.\d+$/.test(t));
  expect(lineCells).toEqual(["3.10", "3.4", "3.3"]);
  expect(screen.getByText("in use: 3.4.0")).toBeInTheDocument();
  expect(screen.getByText("LTS", { selector: ".pill" })).toBeInTheDocument();
  expect(screen.getByText("end of life since 30.06.2025")).toHaveClass(
    "text-muted",
  );

  // Components: role in words, the managed version.
  expect(screen.getByText("managed dependency")).toBeInTheDocument();
  expect(screen.getByText("the product itself")).toBeInTheDocument();
  expect(screen.getByText("10.1.33")).toBeInTheDocument();

  // Open findings without the product column.
  const link = screen.getByRole("link", { name: "Partial PUT" });
  expect(link).toHaveAttribute("href", "/v/CVE-2025-24813");
  expect(screen.getByText(/tomcat 10\.1\.33 in 3\.4\.0/)).toBeInTheDocument();
  expect(screen.getByText("against 3.4.0")).toBeInTheDocument();

  // Recently resolved is collapsed.
  const fold = screen.getByText("Recently resolved").closest("details")!;
  expect(fold).not.toHaveAttribute("open");
  fireEvent.click(within(fold).getByText("Recently resolved"));
  expect(within(fold).getByText("resolved")).toBeInTheDocument();
});

test("one component, several running versions, nothing open", async () => {
  const d = detail({
    components: [
      {
        name: "php",
        role: "self",
        packages: [],
        versions: [
          { running: "8.3.30", version: "8.3.30" },
          { running: "8.4.1", version: "8.4.1" },
        ],
        counts: { now: 0, soon: 0, nofix: 0, watch: 0 },
      },
    ],
    findings: [],
    resolved: [],
    lines: [],
  });
  d.product = product({
    running: [
      running(),
      running({
        version: "8.4.1",
        line: "8.4",
        hosts: 3,
        behind: false,
        latestInLine: "",
      }),
    ],
    level: "clear",
    note: "",
    baselined: false,
  });
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="php" />);
  expect(await screen.findByText("First scan running")).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: /Components/ })).toBeNull();
  expect(screen.getByText("up to date")).toBeInTheDocument();
  expect(screen.getAllByText(/from watchlist/)).toHaveLength(2);
  expect(screen.queryByText(/hosts?\b/)).toBeNull();
  expect(screen.getByText("against 8.3.30, 8.4.1")).toBeInTheDocument();
  expect(
    screen.getByText("Nothing open against your versions."),
  ).toBeInTheDocument();
  expect(screen.getByText("No release lines known yet.")).toBeInTheDocument();
  expect(screen.getByText("Nothing resolved yet.")).toBeInTheDocument();
});

test("a fix only in a prerelease: no fix yet, no upgrade arrow", async () => {
  const d = detail({
    product: bazarr(),
    components: [
      {
        name: "bazarr",
        role: "self",
        packages: [],
        versions: [{ running: "1.6.2", version: "1.6.2" }],
        counts: { now: 0, soon: 0, nofix: 1, watch: 2 },
      },
      {
        name: "flask",
        role: "managed",
        packages: ["flask"],
        versions: [{ running: "1.6.2", version: "3.1.0" }],
        counts: { now: 0, soon: 0, nofix: 0, watch: 0 },
      },
    ],
    findings: [bazarrFinding()],
    resolved: [],
  });
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="bazarr" />);
  expect(
    await screen.findByText("No fix yet", { selector: ".phead-side .do" }),
  ).toHaveClass("do-nofix");
  const side = document.querySelector(".phead-side")!;
  expect(side).toHaveTextContent("0patch now0patch soon1no fix yet2watch");
  expect(within(side as HTMLElement).queryByText("Patch now")).toBeNull();

  // Components count it on its own as well.
  const heads = screen
    .getAllByRole("columnheader")
    .map((h) => h.textContent)
    .filter((t) => /Patch|No fix|Watch/.test(t ?? ""));
  expect(heads).toEqual(["Patch now", "Patch soon", "No fix yet", "Watch"]);
  const self = screen.getByText("the product itself").closest("tr")!;
  expect(
    within(self).getByText("1", { selector: ".cnt" }).closest("td"),
  ).toHaveAttribute("data-label", "No fix yet");

  // The finding's badge says its action, not its stored level.
  expect(screen.getByText("No fix yet", { selector: "td .do" })).toHaveClass(
    "do-nofix",
  );
  expect(screen.queryByText("Patch now", { selector: ".do" })).toBeNull();

  // The finding names the prerelease, not as an upgrade.
  expect(screen.getByText("no stable fix yet").closest("td")).toHaveTextContent(
    "no stable fix yet · 1.6.3-beta.11",
  );
  expect(screen.queryByText(/→ 1\.6\.3-beta\.11/)).toBeNull();
});

test("header action before and after the first scan", async () => {
  const d = detail();
  d.product.level = "clear";
  d.product.baselined = false;
  getProductMock.mockResolvedValue(d);
  const { unmount } = render(<ProductPage id="spring-boot" />);
  expect(await screen.findByText("First scan running")).toHaveClass(
    "text-muted",
  );
  expect(screen.queryByText("Nothing to do")).toBeNull();
  unmount();

  const done = detail();
  done.product.level = "clear";
  done.product.baselined = true;
  done.product.running = [running({ behind: false })];
  getProductMock.mockResolvedValue(done);
  const second = render(<ProductPage id="spring-boot" />);
  expect(await screen.findByText("Nothing to do")).toHaveClass("do-clear");
  expect(screen.queryByText("First scan running")).toBeNull();
  second.unmount();

  // Nothing open but a version behind the latest: an update, not idle.
  const behind = detail();
  behind.product.level = "clear";
  behind.product.baselined = true;
  behind.product.running = [running({ behind: true })];
  getProductMock.mockResolvedValue(behind);
  const third = render(<ProductPage id="spring-boot" />);
  expect(
    await screen.findByText("Update", { selector: ".phead-side .do" }),
  ).toHaveClass("do-update");
  expect(screen.queryByText("Nothing to do")).toBeNull();
  third.unmount();

  const found = detail();
  found.product.level = "watch";
  found.product.baselined = false;
  getProductMock.mockResolvedValue(found);
  render(<ProductPage id="spring-boot" />);
  expect(
    await screen.findByText("Watch", { selector: ".phead-side .do" }),
  ).toHaveClass("do-watch");
  // Findings so far: the badge, the note that the scan is not done, the counts.
  expect(
    screen.getByText("First scan running", { selector: ".phead-side *" }),
  ).toHaveClass("l2");
  expect(document.querySelector(".phead-side")).toHaveTextContent("2watch");
});

test("upgrade targets say what is known about them", async () => {
  const d = detail();
  d.product.checkScope = "self";
  d.product.running = [
    running({
      version: "3.4.0",
      latestInLine: "3.4.13",
      latest: "4.2.0",
      latestInLineCheck: { affected: 2, unknown: 0, complete: true },
      latestCheck: { affected: 0, unknown: 0, complete: true },
    }),
    running({
      version: "3.5.1",
      latestInLine: "3.5.9",
      latest: "4.2.0",
      latestInLineCheck: null,
      latestCheck: { affected: 0, unknown: 0, complete: false },
    }),
  ];
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);
  expect(await screen.findByText("2 known vulnerabilities so far")).toHaveClass(
    "l2",
    "warn-t",
  );
  const self = screen.getByText(
    "none known in Spring Boot itself; managed libraries not checked",
  );
  expect(self).toHaveClass("l2");
  expect(self).not.toHaveClass("warn-t");
  expect(screen.getByText("not fully checked")).not.toHaveClass("warn-t");
  // An unchecked target gets no line.
  const cell = screen.getByText("3.5.9").closest("td")!;
  expect(cell.querySelector(".l2")).toBeNull();
});

test("no upgrade target line before the first scan", async () => {
  const d = detail();
  d.product.baselined = false;
  d.product.running = [
    running({ latestCheck: { affected: 3, unknown: 0, complete: true } }),
  ];
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);
  await screen.findByRole("heading", { name: "Spring Boot" });
  expect(screen.queryByText(/known vulnerabilit/)).toBeNull();
});

test("several running versions in the components table", async () => {
  const d = detail();
  d.product.running = [
    running({ version: "3.4.0" }),
    running({ version: "3.5.1" }),
  ];
  d.components[1].versions = [
    { running: "3.4.0", version: "10.1.33" },
    { running: "3.5.1", version: "" },
  ];
  d.components[0].versions = [];
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);
  expect(await screen.findByText("in 3.5.1")).toBeInTheDocument();
  expect(screen.getByText("in 3.4.0")).toBeInTheDocument();
});

const versionRows: ProductDetail["versions"] = [
  {
    version: "4.2.0",
    line: "4.2",
    published: "2026-11-01T00:00:00Z",
    running: false,
    hosts: 0,
    latest: true,
    latestInLine: true,
    checked: true,
    complete: true,
    affected: ["CVE-2026-9"],
    unknown: [],
  },
  {
    version: "3.4.0",
    line: "3.4",
    published: null,
    running: true,
    hosts: 1,
    latest: false,
    latestInLine: false,
    checked: true,
    complete: true,
    affected: [],
    unknown: [],
  },
];
const versionVulns = {
  "CVE-2026-9": { id: "CVE-2026-9", summary: "Bad", severity: "high" },
};

test("the Versions section sits between Running and Release lines", async () => {
  getProductMock.mockResolvedValue(
    detail({ versions: versionRows, versionVulns }),
  );
  render(<ProductPage id="spring-boot" />);
  const h = await screen.findByRole("heading", { name: /^Versions/ });
  expect(h).toHaveTextContent("1 newer release checked");
  const titles = screen
    .getAllByRole("heading", { level: 2 })
    .map((e) => e.textContent ?? "");
  const at = titles.findIndex((t) => t.startsWith("Versions"));
  expect(titles[at - 1]).toMatch(/^Running/);
  expect(titles[at + 1]).toMatch(/^Release lines/);
  expect(screen.getByText("1 new")).toBeInTheDocument();
});

test("no Versions section without rows", async () => {
  getProductMock.mockResolvedValue(detail());
  render(<ProductPage id="spring-boot" />);
  await screen.findByRole("heading", { name: "Spring Boot" });
  expect(screen.queryByRole("heading", { name: /^Versions/ })).toBeNull();
});

test("no Versions section before the first scan", async () => {
  const d = detail({ versions: versionRows, versionVulns });
  d.product.baselined = false;
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);
  await screen.findByRole("heading", { name: "Spring Boot" });
  expect(screen.queryByRole("heading", { name: /^Versions/ })).toBeNull();
  expect(screen.queryByText("4.2.0", { selector: ".vtable *" })).toBeNull();
});

test("running rows link the hosts reported running them", async () => {
  const d = detail({
    hosts: [
      { name: "db1", version: "3.4.0", state: "stale" },
      { name: "h3", version: "3.4.0", state: "ok" },
      { name: "h4", version: "3.4.0", state: "ok" },
      { name: "h5", version: "3.4.0", state: "dropped" },
      { name: "h6", version: "3.4.0", state: "ok" },
      { name: "h7", version: "3.4.0", state: "ok" },
      { name: "web 1", version: "3.4.0", state: "ok" },
      { name: "other", version: "3.5.1", state: "ok" },
    ],
  });
  d.product.running[0].hosts = 7;
  d.product.running[0].reported = true;
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);

  const db1 = await screen.findByRole("link", { name: "db1" });
  expect(db1).toHaveAttribute("href", "/h/db1");
  // A stale host steps back.
  expect(db1).toHaveClass("text-faint");
  // A host on another version is not listed.
  expect(screen.queryByRole("link", { name: "other" })).toBeNull();
  // A dropped host no longer counts and is not named.
  expect(screen.queryByRole("link", { name: "h5" })).toBeNull();
  const l2 = db1.closest(".l2")!;
  expect(l2).toHaveTextContent(
    "line 3.4 · 6 hosts · db1, h3, h4, h6, h7 +1 more",
  );
});

test("a dropped host is neither counted nor named", async () => {
  const d = detail({
    hosts: [
      { name: "web1", version: "3.4.0", state: "ok" },
      { name: "old1", version: "3.4.0", state: "dropped" },
    ],
  });
  d.product.running[0].hosts = 1;
  d.product.running[0].reported = true;
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);
  const web1 = await screen.findByRole("link", { name: "web1" });
  expect(web1.closest(".l2")).toHaveTextContent("line 3.4 · 1 host · web1");
  expect(screen.queryByRole("link", { name: "old1" })).toBeNull();
});

test("a reported version whose only hosts are dropped claims nothing", async () => {
  const d = detail({
    hosts: [{ name: "old1", version: "3.4.0", state: "dropped" }],
  });
  d.product.running[0].reported = true;
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);
  expect(await screen.findByText("line 3.4")).toBeInTheDocument();
  expect(screen.queryByText(/host/)).toBeNull();
  expect(screen.queryByText(/from watchlist/)).toBeNull();
  expect(screen.queryByRole("link", { name: "old1" })).toBeNull();
});

test("a running row counts only the hosts that report it", async () => {
  const d = detail({
    hosts: [
      { name: "web1", version: "3.4.0", state: "ok" },
      { name: "web2", version: "3.4.0", state: "ok" },
    ],
  });
  // Listed in the watchlist too: its stored count does not add a host.
  d.product.running[0].hosts = 3;
  d.product.running[0].reported = true;
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);
  const web1 = await screen.findByRole("link", { name: "web1" });
  expect(web1.closest(".l2")).toHaveTextContent(
    "line 3.4 · 2 hosts · web1, web2",
  );
  expect(screen.queryByText(/from watchlist/)).toBeNull();
});

test("a reported running row without a named host claims no source", async () => {
  const d = detail();
  d.product.running[0].reported = true;
  getProductMock.mockResolvedValue(d);
  render(<ProductPage id="spring-boot" />);
  expect(await screen.findByText("line 3.4")).toBeInTheDocument();
  expect(screen.queryByText(/from watchlist/)).toBeNull();
});

test("the version in use names its hosts in the Versions table", async () => {
  getProductMock.mockResolvedValue(
    detail({
      versions: versionRows,
      versionVulns,
      hosts: [
        { name: "web1", version: "3.4.0", state: "ok" },
        { name: "db1", version: "3.4.0", state: "ok" },
      ],
    }),
  );
  render(<ProductPage id="spring-boot" />);
  await screen.findByRole("heading", { name: /^Versions/ });
  const row = screen
    .getByText("3.4.0", { selector: ".vtable .ver" })
    .closest("tr")!;
  expect(within(row).getByText("in use")).toHaveClass("pill");
  expect(within(row).getByRole("link", { name: "web1" })).toHaveAttribute(
    "href",
    "/h/web1",
  );
  expect(row.querySelector(".l2")).toHaveTextContent(/^web1, db1$/);
});

test("an unknown product shows Not found", async () => {
  getProductMock.mockRejectedValue(
    Object.assign(new Error("not found"), { status: 404 }),
  );
  render(<ProductPage id="nope" />);
  expect(
    await screen.findByRole("heading", { name: "Not found" }),
  ).toBeInTheDocument();
  expect(document.title).toBe(`Radar${ensp}·${ensp}Not found`);
  expect(
    screen.getByRole("link", { name: "Back to the overview" }),
  ).toBeInTheDocument();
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

import { fireEvent, render, screen, within } from "@testing-library/react";

import { getVuln } from "../api/client";
import type { FindingRow, VulnDetail } from "../api/types";
import { bazarrFinding, finding, hoursAgo } from "../test/fixtures";
import {
  byPackage,
  fixFor,
  isTitle,
  reasons,
  runningFor,
  verdictText,
  verdictTitle,
  VulnPage,
  waitingFix,
} from "./Vuln";

vi.mock("../api/client", () => ({
  getVuln: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getVulnMock = vi.mocked(getVuln);
const ensp = String.fromCharCode(0x2002);

function java(): VulnDetail {
  return {
    id: "CVE-2026-114938",
    aliases: ["GHSA-6g7j-4xh3-xq2q"],
    title: "",
    summary: "Java4Shell: remote code execution in Base64 decoding",
    details: "Line one.\n<b>not html</b>",
    published: "2026-11-17T00:00:00Z",
    modified: null,
    cwes: ["CWE-122"],
    vector: "",
    signals: {
      severity: "high",
      cvss: 8.1,
      kev: true,
      kevAdded: "2026-11-20T00:00:00Z",
      epss: 0.72539,
      exploit: true,
      redhat: "critical",
    },
    level: "now",
    triggers: ["kev", "critical"],
    plain: {
      text: "A memory bug in the decoder.",
      model: "small-model",
      at: "2026-11-18T10:00:00Z",
    },
    needs: {
      text: "No login.",
      model: "small-model",
      at: "2026-11-18T10:00:00Z",
    },
    records: [
      {
        source: "openjdk",
        sourceId: "CVE-2026-114938",
        url: "https://openjdk.org/groups/vulnerability/advisories/2026-11-17",
        severity: "high",
        cvss: 8.1,
        vector: "",
        published: "2026-11-17T00:00:00Z",
        modified: null,
        withdrawn: false,
        affected: [
          {
            ecosystem: "JDK",
            package: "temurin-25",
            ranges: [{ introduced: "25", fixed: "", lastAffected: "25.0.5" }],
            versions: [],
          },
        ],
      },
      {
        source: "evil",
        sourceId: "X-1",
        url: "javascript:alert(1)",
        severity: "none",
        cvss: null,
        vector: "",
        published: null,
        modified: "2026-11-19T00:00:00Z",
        withdrawn: true,
        affected: [],
      },
    ],
    findings: [
      finding({
        id: 141,
        vulnId: "CVE-2026-114938",
        productId: "java",
        productName: "Java 25",
        component: "java",
        version: "25.0.4",
        running: "25.0.4",
        fixedIn: "25.0.5.1",
      }),
    ],
    timeline: [
      { at: "2026-11-17T00:00:00Z", kind: "published", text: "Published" },
    ],
  };
}

afterEach(() => {
  getVulnMock.mockReset();
  window.history.replaceState(null, "", "/");
});

test("verdictText", () => {
  expect(verdictText("now", ["kev", "critical"], 1)).toBe(
    "Patch now: exploited in the wild, critical severity",
  );
  expect(verdictText("watch", [], 2)).toBe("Watch: no urgent signal");
  expect(verdictText("nofix", ["critical"], 1)).toBe(
    "No fix yet: critical severity",
  );
  expect(verdictText("now", ["kev"], 0)).toBe("Nothing running is affected");
});

test("fixFor names one upgrade only when all open findings agree", () => {
  const a = finding({ running: "8.1.2", fixedIn: "8.1.40" });
  const b = finding({ running: "8.3.30", fixedIn: "8.3.31" });
  const c = finding({ running: "8.3.29", fixedIn: "8.3.31" });
  const old = finding({ fixedIn: "7.0", resolvedAt: hoursAgo(1) });
  expect(fixFor([a, b])).toEqual({ version: "", perVersion: 2 });
  // A resolved finding with another fix does not split the open ones.
  expect(fixFor([b, c, old])).toEqual({ version: "8.3.31", perVersion: 0 });
  expect(fixFor([old])).toEqual({ version: "7.0", perVersion: 0 });
});

test("waitingFix needs every finding behind the fix to wait", () => {
  const nofix = bazarrFinding();
  const stable = bazarrFinding({
    id: 9,
    productId: "x",
    action: "now",
    nofixReason: undefined,
  });
  const older = bazarrFinding({
    id: 10,
    productId: "y",
    nofixReason: "older-line",
  });
  expect(waitingFix([nofix], fixFor([nofix]))).toEqual(nofix);
  expect(waitingFix([nofix, stable], fixFor([nofix, stable]))).toBeNull();
  // Findings that wait for different reasons read as unknown.
  expect(waitingFix([nofix, older], fixFor([nofix, older]))?.nofixReason).toBe(
    "unknown",
  );
  // Two images that wait for upstream: the programs of both.
  const up = (id: number, upstream: string) =>
    bazarrFinding({ id, nofixReason: "upstream", upstream });
  const both = [up(11, "cosign, docker-compose"), up(12, "cosign, crane")];
  expect(waitingFix(both, fixFor(both))?.upstream).toBe(
    "cosign, docker-compose, crane",
  );
});

test("byPackage merges and runningFor ties versions to packages", () => {
  const range = (introduced: string, fixed: string) => ({
    introduced,
    fixed,
    lastAffected: "",
  });
  const tomcat = "org.apache.tomcat.embed:tomcat-embed-core";
  const pkgs = byPackage([
    {
      ecosystem: "Maven",
      package: tomcat,
      ranges: [range("10.1.0", "10.1.35")],
      versions: [],
    },
    {
      ecosystem: "Maven",
      package: tomcat,
      ranges: [range("9.0.0", "9.0.99")],
      versions: ["9.0.1"],
    },
    {
      ecosystem: "Maven",
      package: "io.netty:netty-common",
      ranges: [range("10.0.0", "11")],
      versions: [],
    },
  ]);
  expect(pkgs).toHaveLength(2);
  expect(pkgs[0].ranges).toHaveLength(2);
  const versions = (fs: FindingRow[]) =>
    runningFor(pkgs, fs).map((ms) => ms.map((m) => m.version));
  const tomcatF = finding({ component: "tomcat", version: "10.1.33" });
  const javaF = finding({ id: 2, component: "java", version: "10.5" });
  expect(versions([tomcatF])).toEqual([["10.1.33"], []]);
  // No package carries the component's name: placed by range.
  expect(versions([javaF])).toEqual([[], ["10.5"]]);
  // Also beside a finding that a name ties.
  expect(versions([tomcatF, javaF])).toEqual([["10.1.33"], ["10.5"]]);
  // The package a finding names ties it, whatever the component is called,
  // but only in its own ecosystem.
  const netty = finding({
    component: "npm:netty",
    package: "io.netty:netty-common",
    ecosystem: "Maven",
    version: "4.1",
  });
  expect(versions([netty])).toEqual([[], ["4.1"]]);
  expect(versions([{ ...netty, ecosystem: "npm" }])).toEqual([[], []]);
  // The fix travels with the version: it names the row.
  expect(runningFor(pkgs, [{ ...tomcatF, fixedIn: "10.1.35" }])[0]).toEqual([
    { version: "10.1.33", fixedIn: "10.1.35" },
  ]);
});

test("renders the vulnerability page", async () => {
  getVulnMock.mockResolvedValue(java());
  render(<VulnPage id="CVE-2026-114938" />);
  const verdict = await screen.findByRole("heading", {
    name: "Patch now: upgrade Java 25 to 25.0.5.1",
  });
  expect(document.title).toBe(`Radar${ensp}·${ensp}CVE-2026-114938`);
  // The id names the page once, with the names that say something else.
  const head = screen.getByRole("heading", { level: 1 });
  expect(head).toHaveTextContent(/^CVE-2026-114938$/);
  expect(head.closest(".vhead")).toHaveTextContent(
    "Overview /CVE-2026-114938GHSA-6g7j-4xh3-xq2q, CWE-122Open advisory",
  );
  // The title says what it is, then the plain words, both before the verdict
  // and without a heading.
  const title = document.querySelector(".vtitle")!;
  expect(title).toHaveTextContent(
    /^Java4Shell: remote code execution in Base64 decoding$/,
  );
  const lead = document.querySelector(".vlead")!;
  expect(lead).toHaveTextContent("A memory bug in the decoder.");
  expect(
    title.compareDocumentPosition(lead) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();
  expect(
    lead.compareDocumentPosition(verdict) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "In plain words" })).toBeNull();
  const slate = verdict.closest<HTMLElement>(".slate")!;
  expect(slate).toHaveClass("slate-now");
  expect(slate).toHaveTextContent("You run Java 25 25.0.4, open for 43 days.");
  expect(slate.querySelector("dl")).toHaveTextContent(
    "You run25.0.4Java 25" +
      "Affectedyour versionand every release between it and the fix" +
      "Fixed in25.0.5.1first fixed",
  );
  // The facts say it; nothing is drawn.
  expect(slate.querySelector("dl")?.nextElementSibling).toBeNull();
  // One plain finding is said in full above: no table repeats it.
  expect(screen.queryByRole("heading", { name: "What you run" })).toBeNull();
  expect(
    screen.getByText("In the CISA KEV catalogue since 20.11.2026"),
  ).toBeInTheDocument();
  expect(
    screen.getByText(/^72\.5.% chance of exploitation within 30 days$/),
  ).toBeInTheDocument();

  // Generated text is labelled; the advisory text stays plain text.
  expect(screen.getByText("A memory bug in the decoder.")).toBeInTheDocument();
  expect(
    screen.getAllByText(
      /^Written by small-model from the sources below, 18\.11\.2026\.$/,
    ),
  ).toHaveLength(2);
  expect(screen.getByText(/<b>not html<\/b>/)).toBeInTheDocument();
  expect(document.querySelector(".details b")).toBeNull();
  // The advisory's own summary is the title: its text below does not repeat it.
  expect(document.querySelector(".details")).toHaveTextContent(/^Line one\./);

  // Affected versions: the source's range, with the version in use placed.
  const affected = screen.getByRole("table");
  expect(affected.closest(".range-rec")).toHaveTextContent(
    /^openjdkCVE-2026-114938/,
  );
  expect(
    within(within(affected).getAllByRole("row")[1])
      .getAllByRole("cell")
      .map((c) => c.textContent),
  ).toEqual([
    "temurin-25 JDK",
    "from 25 through 25.0.5",
    "after 25.0.5",
    "25.0.4 affected",
  ]);

  // Sources: external links only for web addresses.
  const ext = screen.getByRole("link", { name: "CVE-2026-114938" });
  expect(ext).toHaveAttribute("target", "_blank");
  expect(ext).toHaveAttribute("rel", "noreferrer noopener");
  expect(screen.queryByRole("link", { name: "X-1" })).toBeNull();

  expect(screen.getByRole("link", { name: "Open advisory" })).toHaveAttribute(
    "href",
    "https://openjdk.org/groups/vulnerability/advisories/2026-11-17",
  );
  fireEvent.click(screen.getByRole("link", { name: "Java 25" }));
  expect(window.location.pathname).toBe("/p/java");
});

test("a fixed release with known vulnerabilities points to the clean one", async () => {
  const v = java();
  v.findings[0] = { ...v.findings[0], fixKnown: 2, cleanIn: "25.0.6" };
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  const verdict = await screen.findByRole("heading", {
    name: "Patch now: upgrade Java 25 to 25.0.6",
  });
  expect(verdict.closest(".slate")).toHaveTextContent(
    "25.0.5.1 fixes this but has 2 known vulnerabilities",
  );
  expect(verdict.closest(".slate")?.querySelector("dl")).toHaveTextContent(
    /Fixed in25\.0\.6fixed, nothing else known$/,
  );
});

test("without plain words the advisory's summary is all that leads", async () => {
  const v = java();
  v.plain = null;
  v.aliases = ["DEBIAN-CVE-2026-114938"];
  v.cwes = [];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  await screen.findByRole("heading", { name: /^Patch now/ });
  expect(document.querySelector(".vtitle")).toHaveTextContent(
    /^Java4Shell: remote code execution in Base64 decoding$/,
  );
  expect(document.querySelector(".vlead")).toBeNull();
  expect(document.querySelector(".details")).toHaveTextContent(/^Line one\./);
  // An alias that only wraps the id is the same name again.
  expect(document.querySelector(".vhead-ids")).toBeNull();
});

test("a summary that is a whole description is no title", async () => {
  const long = `${"The decoder writes past the end of its buffer. ".repeat(4)}End.`;
  getVulnMock.mockResolvedValue({ ...java(), summary: long, details: "" });
  const { unmount } = render(<VulnPage id="CVE-2026-114938" />);
  await screen.findByRole("heading", { name: /^Patch now/ });
  // With the plain words leading it stands as the advisory text.
  expect(document.querySelector(".vtitle")).toBeNull();
  expect(document.querySelector(".vlead")).toHaveTextContent(
    "A memory bug in the decoder.",
  );
  expect(document.querySelector(".details")).toHaveTextContent(long);
  unmount();

  // Without them it leads as text, once.
  getVulnMock.mockResolvedValue({
    ...java(),
    summary: long,
    details: "",
    plain: null,
  });
  render(<VulnPage id="CVE-2026-114938" />);
  await screen.findByRole("heading", { name: /^Patch now/ });
  expect(document.querySelector(".vtitle")).toBeNull();
  expect(document.querySelector(".vlead")).toHaveTextContent(long);
  expect(document.querySelector(".details")).toBeNull();
  expect(isTitle("one line")).toBe(true);
  expect(isTitle("two\nlines")).toBe(false);
  expect(isTitle("")).toBe(false);
});

test.each<[string, Partial<VulnDetail>, string | null]>([
  [
    "the generated title when no source gives a summary",
    { summary: "", title: "Out-of-bounds write in bccomp()" },
    "Out-of-bounds write in bccomp()",
  ],
  ["no title when there is neither", { summary: "", title: "" }, null],
])("the page is named by %s", async (_, over, want) => {
  getVulnMock.mockResolvedValue({ ...java(), ...over });
  render(<VulnPage id="CVE-2026-114938" />);
  await screen.findByRole("heading", { name: /^Patch now/ });
  const title = document.querySelector(".vtitle");
  if (want === null) expect(title).toBeNull();
  else expect(title).toHaveTextContent(want);
  expect(document.querySelector(".details")).toHaveTextContent(/^Line one\./);
});

test("several findings: facts for each, and a table", async () => {
  const v = java();
  const spring = finding({
    id: 2,
    productId: "spring-boot",
    productName: "Spring Boot",
    component: "tomcat",
    version: "10.1.33",
    running: "3.4.0",
    fixedIn: "10.1.35",
  });
  const old = finding({ id: 3, productName: "Old", resolvedAt: hoursAgo(5) });
  v.findings.push(spring, old);
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  const verdict = await screen.findByRole("heading", {
    name: "Patch now: exploited in the wild, critical severity",
  });
  const slate = verdict.closest<HTMLElement>(".slate")!;
  expect(slate).toHaveTextContent("The versions need different upgrades.");
  expect(slate.querySelectorAll(".fixfacts")).toHaveLength(2);
  expect(slate.querySelectorAll(".fixfacts-name")[1]).toHaveTextContent(
    "Spring Boot, tomcat",
  );
  expect(slate).not.toHaveTextContent("Old");
  // What is open stands in the table, what is resolved folded under it.
  const [table] = screen.getAllByRole("table");
  expect(within(table).getAllByRole("row")).toHaveLength(4);
  expect(within(table).getByText("Action")).toBeInTheDocument();
  expect(within(table).queryByText("Old")).toBeNull();
  const more = within(table).getByRole("button", {
    name: "1 resolved earlier",
  });
  expect(more).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(more);
  expect(more).toHaveAttribute("aria-expanded", "true");
  expect(within(table).getAllByRole("row")).toHaveLength(5);
  expect(within(table).getByText("Old")).toBeInTheDocument();
  expect(window.location.pathname).toBe("/");
  fireEvent.click(within(table).getByText("3.4.0"));
  expect(window.location.pathname).toBe("/p/spring-boot");
});

test("a single finding in a library names the library", async () => {
  const v = java();
  v.level = "watch";
  const lib = (id: number, running: string) =>
    finding({
      id,
      productName: "myapp",
      component: "golang.org/x/net",
      version: "v0.22.0",
      running,
      action: "watch",
    });
  // Two product versions with the same library share the facts, both named.
  v.findings = [lib(1, "1.2.0"), lib(2, "1.3.0")];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  await screen.findByRole("heading", { name: /^Watch/ });
  expect(document.querySelectorAll(".fixfacts")).toHaveLength(1);
  expect(document.querySelector(".fixfacts dl")).toHaveTextContent(
    "You runv0.22.0golang.org/x/net in myapp 1.2.0, 1.3.0",
  );
  expect(document.querySelector(".slate")).toHaveClass("slate-watch");
});

test("verdictTitle names the library whose version the fix is", () => {
  const v = java();
  v.findings = [
    finding({
      productId: "spring-boot",
      productName: "Spring Boot",
      component: "tomcat",
      version: "10.1.33",
      running: "3.4.0",
      fixedIn: "10.1.35",
    }),
  ];
  expect(verdictTitle(v)).toBe("Patch now: upgrade tomcat to 10.1.35");
  v.findings[0].resolvedAt = hoursAgo(1);
  expect(verdictTitle(v)).toBe("Nothing running is affected");
});

test("verdictTitle of a library nobody knows a fix for names no upgrade", () => {
  const v = java();
  v.level = "nofix";
  v.triggers = ["critical"];
  v.findings = [
    finding({
      component: "glibc",
      version: "2.41",
      running: "0.1.27",
      fixedIn: "",
      action: "nofix",
      nofixReason: "unknown",
    }),
  ];
  expect(verdictTitle(v)).toBe("No fix yet: critical severity");
});

test("reasons put what speaks for urgency first", () => {
  const { signals } = java();
  const rs = reasons({
    signals: {
      ...signals,
      kev: false,
      exploit: false,
      severity: "low",
      cvss: null,
      redhat: "none",
      epss: 0.5,
    },
  });
  expect(rs.map((r) => r.hit)).toEqual([true, false, false, false]);
  expect(rs[0].what).toMatch(/^50\.0.% chance/);
  expect(rs.slice(1).map((r) => r.what)).toEqual([
    "Not known to be exploited",
    "No public exploit known",
    "Low severity",
  ]);
  const none = reasons({
    signals: { ...signals, severity: "none", cvss: null, epss: null },
  }).map((r) => r.what);
  expect(none).toContain("Severity unknown");
  expect(none).toContain("No exploitation forecast yet");
});

test.each<[string, Partial<FindingRow>, string, string]>([
  [
    "no image",
    { fixedIn: "1.6.4", nofixReason: "noimage", nofixRelease: "1.6.5" },
    "no image yet",
    "fixed in 1.6.5, no image yet",
  ],
  [
    "upstream's build",
    { fixedIn: "1.27.5", nofixReason: "upstream", upstream: "cosign" },
    "waits for upstream",
    "fixed in 1.27.5, waits for upstream's next build of cosign",
  ],
])("no fix yet, %s: no upgrade to it", async (_, over, text, sub) => {
  const v = java();
  v.level = "nofix";
  v.findings = [bazarrFinding({ vulnId: "CVE-2026-114938", ...over })];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  expect(
    await screen.findByRole("heading", { name: `No fix yet: ${sub}` }),
  ).toBeInTheDocument();
  expect(screen.queryByText(/upgrade/i)).toBeNull();
  expect(document.querySelector(".fixfacts dl")).toHaveTextContent(
    `Fixed in${text}${sub}`,
  );
});

test("a fix that is released asks to deploy it, not to raise the package", async () => {
  const v = java();
  v.level = "soon";
  v.findings = [
    finding({
      productName: "paradroid",
      component: "stdlib",
      version: "1.27.4",
      running: "0.1.23",
      fixedIn: "1.27.5",
      fixRelease: "0.1.25",
      deploy: "0.1.25",
      level: "soon",
      action: "soon",
    }),
  ];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-1" />);
  expect(
    await screen.findByRole("heading", {
      name: "Patch soon: deploy paradroid 0.1.25",
    }),
  ).toBeInTheDocument();
  expect(document.querySelector(".fixfacts dl")).toHaveTextContent(
    "Fixed in0.1.25released, deploy paradroid",
  );
});

test("an unknown vuln shows Not found, other errors say so", async () => {
  getVulnMock.mockRejectedValue(
    Object.assign(new Error("not found"), { status: 404 }),
  );
  const { unmount } = render(<VulnPage id="CVE-0" />);
  expect(
    await screen.findByRole("heading", { name: "Not found" }),
  ).toBeInTheDocument();
  unmount();

  getVulnMock.mockRejectedValue(new Error("offline"));
  render(<VulnPage id="CVE-0" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
});

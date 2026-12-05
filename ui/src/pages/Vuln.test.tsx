import { fireEvent, render, screen } from "@testing-library/react";

import { getVuln } from "../api/client";
import type { VulnDetail } from "../api/types";
import { bazarrFinding, finding, hoursAgo } from "../test/fixtures";
import {
  byPackage,
  fixFor,
  runningFor,
  verdictText,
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
            package: "temurin-21",
            ranges: [{ introduced: "21", fixed: "", lastAffected: "21.0.13" }],
            versions: [],
          },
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
      finding({
        id: 142,
        productId: "java",
        productName: "Java 25",
        component: "java",
        version: "25.0.1",
        running: "25.0.1",
        fixedIn: "25.0.2",
        verdict: "unknown",
        muted: true,
        resolvedAt: hoursAgo(10),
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

test("verdictText and fixFor", () => {
  expect(verdictText("now", ["kev", "critical"], 1)).toBe(
    "Patch now: exploited in the wild, critical severity",
  );
  expect(verdictText("watch", [], 2)).toBe("Watch: no urgent signal");
  expect(verdictText("soon", ["odd"], 1)).toBe("Patch soon: odd");
  expect(verdictText("clear", [], 0)).toBe("Nothing running is affected");
  expect(verdictText("now", ["kev"], 0)).toBe("Nothing running is affected");

  const open = finding({ fixedIn: "2.0" });
  const done = finding({ fixedIn: "1.0", resolvedAt: hoursAgo(1) });
  expect(fixFor([open, done])).toEqual({ version: "2.0", perVersion: 0 });
  expect(fixFor([done])).toEqual({ version: "1.0", perVersion: 0 });
  expect(fixFor([])).toEqual({ version: "", perVersion: 0 });
});

test("fixFor names one upgrade only when all open findings agree", () => {
  const a = finding({ running: "8.1.2", fixedIn: "8.1.40" });
  const b = finding({ running: "8.3.30", fixedIn: "8.3.31" });
  const c = finding({ running: "8.3.29", fixedIn: "8.3.31" });
  expect(fixFor([a, b])).toEqual({ version: "", perVersion: 2 });
  expect(fixFor([b, c])).toEqual({ version: "8.3.31", perVersion: 0 });
  // A resolved finding with another fix does not split the open ones.
  const old = finding({ fixedIn: "7.0", resolvedAt: hoursAgo(1) });
  expect(fixFor([b, c, old])).toEqual({ version: "8.3.31", perVersion: 0 });
});

test("disagreeing fixes point to the table instead of one version", async () => {
  const v = java();
  v.findings = [
    v.findings[0],
    finding({
      id: 143,
      productId: "java21",
      productName: "Java 21",
      component: "java",
      version: "21.0.9",
      running: "21.0.9",
      fixedIn: "21.0.10",
    }),
  ];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  expect(
    await screen.findByText("see the upgrade per version below"),
  ).toBeInTheDocument();
  expect(screen.queryByText(/^upgrade to/)).not.toBeInTheDocument();
  expect(screen.getByText("per version")).toBeInTheDocument();
  expect(
    screen.getByText("2 different upgrades, see below"),
  ).toBeInTheDocument();
});

test("a fixed release with known vulnerabilities points to the clean one", async () => {
  const v = java();
  v.findings[0] = { ...v.findings[0], fixKnown: 2, cleanIn: "25.0.6" };
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  const go = (await screen.findByText(/^upgrade to/)).closest(".verdict-go")!;
  expect(go).toHaveTextContent(/^upgrade to 25\.0\.6/);
  const notes = screen.getAllByText(
    "25.0.5.1 fixes this but has 2 known vulnerabilities",
  );
  // The verdict, the Fix tile and the row of the open finding.
  expect(notes).toHaveLength(3);
  for (const n of notes) expect(n).toHaveClass("warn-t");
  const tile = screen.getByText("Fix").closest(".sig-tile")!;
  expect(tile.querySelector(".v")).toHaveTextContent("25.0.6");
  expect(tile.querySelector(".v")).toHaveClass("tone-ok");
});

test("a fixed release with other known vulnerabilities says so", async () => {
  const v = java();
  v.findings[0] = { ...v.findings[0], fixKnown: 1, cleanIn: "" };
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  const go = (await screen.findByText(/^upgrade to/)).closest(".verdict-go")!;
  expect(go).toHaveTextContent(/^upgrade to 25\.0\.5\.1/);
  expect(
    screen.getByText("25.0.5.1 has 1 other known vulnerability"),
  ).toHaveClass("warn-t");
  const tile = screen.getByText("Fix").closest(".sig-tile")!;
  expect(tile.querySelector(".v")).toHaveTextContent("25.0.5.1");
  expect(tile.querySelector(".v")).toHaveClass("tone-warn");
  expect(tile).toHaveTextContent(
    "fixed release for you; has 1 other known vulnerability",
  );
});

test("a fix only in a prerelease: no fix yet, no upgrade to it", async () => {
  const v = java();
  v.level = "nofix";
  v.findings = [
    bazarrFinding({ vulnId: "CVE-2026-114938" }),
    bazarrFinding({ id: 8, running: "1.5.0", resolvedAt: hoursAgo(10) }),
  ];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  // Header badge, verdict and the finding row all say the action.
  expect(
    await screen.findByText("No fix yet", { selector: ".pills .do" }),
  ).toHaveClass("do-nofix");
  const rows = screen.getAllByText("No fix yet", { selector: "td .do" });
  expect(rows).toHaveLength(2);
  for (const r of rows) expect(r).toHaveClass("do-nofix");
  expect(screen.queryByText("Patch now", { selector: ".do" })).toBeNull();
  expect(screen.getByText(/^No fix yet: /)).toHaveTextContent(
    "No fix yet: exploited in the wild",
  );
  expect(screen.queryByText(/upgrade to/)).toBeNull();
  const go = document.querySelector(".verdict-go")!;
  expect(go).toHaveTextContent("no stable fix yet · 1.6.3-beta.11");

  const tile = screen.getByText("Fix").closest(".sig-tile")!;
  expect(tile.querySelector(".v")).toHaveTextContent("no stable fix yet");
  expect(tile.querySelector(".v")).not.toHaveClass("tone-ok");
  expect(tile).toHaveTextContent("only in prerelease 1.6.3-beta.11");
});

test("a fix only on an older line says so, not no stable fix", async () => {
  const v = java();
  v.level = "nofix";
  v.findings = [
    bazarrFinding({
      vulnId: "CVE-2026-114938",
      running: "1.6.2",
      fixedIn: "1.5.9",
      nofixReason: "older-line",
    }),
  ];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  await screen.findByText("No fix yet", { selector: ".pills .do" });
  expect(document.querySelector(".verdict-go")).toHaveTextContent(
    "no fix for this line · 1.5.9",
  );
  expect(screen.queryByText(/stable/)).toBeNull();
  const tile = screen.getByText("Fix").closest(".sig-tile")!;
  expect(tile.querySelector(".v")).toHaveTextContent("no fix for this line");
  expect(tile).toHaveTextContent("fixed only in 1.5.9, an older line");
});

test("a fix released without an image yet says so", async () => {
  const v = java();
  v.level = "nofix";
  v.findings = [
    bazarrFinding({
      vulnId: "CVE-2026-114938",
      fixedIn: "1.6.4",
      nofixReason: "noimage",
      nofixRelease: "1.6.5",
    }),
  ];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  await screen.findByText("No fix yet", { selector: ".pills .do" });
  // The release without an image is named, not fixedIn.
  expect(document.querySelector(".verdict-go")).toHaveTextContent(
    /^no image yet · 1\.6\.5$/,
  );
  expect(screen.queryByText(/upgrade to/)).toBeNull();
  const tile = screen.getByText("Fix").closest(".sig-tile")!;
  expect(tile.querySelector(".v")).toHaveTextContent(/^no image yet$/);
  expect(tile.querySelector(".v")).not.toHaveClass("tone-ok");
  expect(tile).toHaveTextContent("fixed in 1.6.5, no image yet");
});

test("a fix with no known release says no fix yet", async () => {
  const v = java();
  v.level = "nofix";
  // An older hub sends no reason: read as unknown.
  v.findings = [
    bazarrFinding({
      vulnId: "CVE-2026-114938",
      fixedIn: "1.7.0",
      nofixReason: undefined,
    }),
  ];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  await screen.findByText("No fix yet", { selector: ".pills .do" });
  expect(document.querySelector(".verdict-go")).toHaveTextContent(
    "no fix yet · 1.7.0",
  );
  const tile = screen.getByText("Fix").closest(".sig-tile")!;
  expect(tile.querySelector(".v")).toHaveTextContent(/^no fix yet$/);
  expect(tile).toHaveTextContent("no release with the fix known");
});

test("waitingFix needs every finding behind the fix to wait", () => {
  const nofix = bazarrFinding();
  const stable = bazarrFinding({ id: 9, productId: "x", action: "now" });
  const fix = fixFor([nofix, stable]);
  expect(waitingFix([nofix], fixFor([nofix]))).toEqual(nofix);
  expect(waitingFix([nofix, stable], fix)).toBeNull();
  expect(waitingFix([], fixFor([]))).toBeNull();
  // Findings that wait for different reasons read as unknown.
  const older = bazarrFinding({
    id: 10,
    productId: "y",
    nofixReason: "older-line",
  });
  expect(waitingFix([nofix, older], fixFor([nofix, older]))?.nofixReason).toBe(
    "unknown",
  );
  expect(verdictText("nofix", ["critical"], 1)).toBe(
    "No fix yet: critical severity",
  );
});

test("byPackage merges and runningFor ties versions to packages", () => {
  const pkgs = byPackage([
    {
      ecosystem: "Maven",
      package: "org.apache.tomcat.embed:tomcat-embed-core",
      ranges: [{ introduced: "10.1.0", fixed: "10.1.35", lastAffected: "" }],
      versions: [],
    },
    {
      ecosystem: "Maven",
      package: "org.apache.tomcat.embed:tomcat-embed-core",
      ranges: [{ introduced: "9.0.0", fixed: "9.0.99", lastAffected: "" }],
      versions: ["9.0.1"],
    },
    {
      ecosystem: "Maven",
      package: "io.netty:netty-common",
      ranges: [{ introduced: "10.0.0", fixed: "11", lastAffected: "" }],
      versions: [],
    },
  ]);
  expect(pkgs).toHaveLength(2);
  expect(pkgs[0].ranges).toHaveLength(2);
  expect(pkgs[0].versions).toEqual(["9.0.1"]);
  const tomcat = finding({ component: "tomcat", version: "10.1.33" });
  expect(runningFor(pkgs, [tomcat])).toEqual([["10.1.33"], []]);
  // No package carries the component's name: placed by range.
  const jdk = finding({ component: "java", version: "10.5" });
  expect(runningFor(pkgs, [jdk])).toEqual([[], ["10.5"]]);
});

test("renders the vulnerability page", async () => {
  getVulnMock.mockResolvedValue(java());
  render(<VulnPage id="CVE-2026-114938" />);
  expect(
    screen.getByRole("heading", { name: "CVE-2026-114938" }),
  ).toBeInTheDocument();

  expect(
    await screen.findByRole("heading", {
      name: "Java4Shell: remote code execution in Base64 decoding",
    }),
  ).toBeInTheDocument();
  expect(document.title).toBe(`Radar${ensp}·${ensp}CVE-2026-114938`);
  expect(screen.getByText("GHSA-6g7j-4xh3-xq2q")).toBeInTheDocument();
  expect(
    screen.getByText("Patch now: exploited in the wild, critical severity"),
  ).toBeInTheDocument();
  expect(screen.getByText("Java 25 25.0.4 is affected")).toBeInTheDocument();
  expect(screen.getByText("upgrade to 25.0.5.1")).toBeInTheDocument();

  // Signal tiles.
  expect(screen.getByText("8.1 high")).toBeInTheDocument();
  expect(screen.getByText("Red Hat rates it critical")).toBeInTheDocument();
  expect(screen.getByText("in CISA KEV since 20.11.2026")).toBeInTheDocument();
  expect(screen.getByText("yes")).toBeInTheDocument();
  // The matcher compares against whitespace-collapsed text.
  expect(screen.getByText("72.5 %")).toBeInTheDocument();
  expect(screen.getAllByText("25.0.5.1").length).toBeGreaterThan(0);

  // Generated texts and the advisory text as plain text.
  expect(screen.getByText("A memory bug in the decoder.")).toBeInTheDocument();
  expect(
    screen.getAllByText(/Summarised by small-model, 18\.11\.2026/),
  ).toHaveLength(2);
  expect(screen.getByText(/<b>not html<\/b>/)).toBeInTheDocument();
  expect(document.querySelector(".details b")).toBeNull();

  // Affects you.
  expect(screen.getAllByRole("link", { name: "Java 25" })[0]).toHaveAttribute(
    "href",
    "/p/java",
  );
  expect(screen.getByText(/^resolved /)).toBeInTheDocument();
  expect(screen.getByText(", muted")).toBeInTheDocument();

  // Affected versions: the running version marked on temurin-25 only.
  expect(screen.getByText("your 25.0.4 is affected")).toBeInTheDocument();
  expect(document.querySelectorAll(".bar")).toHaveLength(2);

  // Sources: external links only for web addresses.
  const ext = screen.getByRole("link", { name: "CVE-2026-114938" });
  expect(ext).toHaveAttribute("target", "_blank");
  expect(ext).toHaveAttribute("rel", "noreferrer noopener");
  expect(screen.queryByRole("link", { name: "X-1" })).toBeNull();
  expect(screen.getAllByText("withdrawn").length).toBeGreaterThan(0);

  // Timeline.
  expect(screen.getAllByText("Published").length).toBeGreaterThan(0);

  fireEvent.click(screen.getByText("25.0.4", { selector: ".ver div" }));
  expect(window.location.pathname).toBe("/p/java");
});

test("nothing affected, no generated text, long summary", async () => {
  const v = java();
  v.findings = [];
  v.level = "clear";
  v.triggers = [];
  v.plain = null;
  v.needs = null;
  v.details = v.summary = "word ".repeat(50).trim();
  v.records = [];
  v.timeline = [];
  v.signals = {
    severity: "none",
    cvss: null,
    kev: false,
    kevAdded: null,
    epss: null,
    exploit: false,
    redhat: "none",
  };
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  expect(
    await screen.findByText("Nothing running is affected"),
  ).toBeInTheDocument();
  expect(
    screen.getByRole("heading", { name: "CVE-2026-114938", level: 1 }),
  ).toBeInTheDocument();
  expect(screen.queryByText("In plain words")).toBeNull();
  expect(screen.queryByText("What an attacker needs")).toBeNull();
  expect(screen.queryByText(/Advisory text/)).toBeNull();
  expect(screen.getByText("unknown")).toBeInTheDocument();
  expect(screen.getByText("no CVSS score")).toBeInTheDocument();
  expect(screen.getByText("not listed")).toBeInTheDocument();
  expect(screen.getByText("no fix yet")).toBeInTheDocument();
  expect(screen.getByText("no score yet")).toBeInTheDocument();
  expect(screen.getByText("Nothing you run is affected.")).toBeInTheDocument();
  expect(
    screen.getByText("No source lists affected versions."),
  ).toBeInTheDocument();
  expect(screen.getByText("No source record yet.")).toBeInTheDocument();
  expect(screen.getByText("No events yet.")).toBeInTheDocument();
});

test("an unknown vuln shows Not found, other errors a retry", async () => {
  getVulnMock.mockRejectedValue(
    Object.assign(new Error("not found"), { status: 404 }),
  );
  const { unmount } = render(<VulnPage id="CVE-0" />);
  expect(
    await screen.findByRole("heading", { name: "Not found" }),
  ).toBeInTheDocument();
  expect(document.title).toBe(`Radar${ensp}·${ensp}Not found`);
  unmount();

  getVulnMock.mockRejectedValue(new Error("offline"));
  render(<VulnPage id="CVE-0" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
});

import { fireEvent, render, screen } from "@testing-library/react";

import { getVuln } from "../api/client";
import type { FindingRow, VulnDetail } from "../api/types";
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
  const stable = bazarrFinding({ id: 9, productId: "x", action: "now" });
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
  expect(
    runningFor(pkgs, [finding({ component: "tomcat", version: "10.1.33" })]),
  ).toEqual([["10.1.33"], []]);
  // No package carries the component's name: placed by range.
  expect(
    runningFor(pkgs, [finding({ component: "java", version: "10.5" })]),
  ).toEqual([[], ["10.5"]]);
});

test("renders the vulnerability page", async () => {
  getVulnMock.mockResolvedValue(java());
  render(<VulnPage id="CVE-2026-114938" />);
  expect(
    await screen.findByRole("heading", {
      name: "Java4Shell: remote code execution in Base64 decoding",
    }),
  ).toBeInTheDocument();
  expect(document.title).toBe(`Radar${ensp}·${ensp}CVE-2026-114938`);
  expect(
    screen.getByText("Patch now: exploited in the wild, critical severity"),
  ).toBeInTheDocument();
  expect(screen.getByText("Java 25 25.0.4 is affected")).toBeInTheDocument();
  expect(screen.getByText("upgrade to 25.0.5.1")).toBeInTheDocument();
  expect(screen.getByText("in CISA KEV since 20.11.2026")).toBeInTheDocument();
  expect(screen.getByText("72.5 %")).toBeInTheDocument();

  // Generated text is labelled; the advisory text stays plain text.
  expect(screen.getByText("A memory bug in the decoder.")).toBeInTheDocument();
  expect(
    screen.getAllByText(/Summarised by small-model, 18\.11\.2026/),
  ).toHaveLength(2);
  expect(screen.getByText(/<b>not html<\/b>/)).toBeInTheDocument();
  expect(document.querySelector(".details b")).toBeNull();

  expect(screen.getByText("your 25.0.4 is affected")).toBeInTheDocument();

  // Sources: external links only for web addresses.
  const ext = screen.getByRole("link", { name: "CVE-2026-114938" });
  expect(ext).toHaveAttribute("target", "_blank");
  expect(ext).toHaveAttribute("rel", "noreferrer noopener");
  expect(screen.queryByRole("link", { name: "X-1" })).toBeNull();

  fireEvent.click(screen.getByText("25.0.4", { selector: ".ver div" }));
  expect(window.location.pathname).toBe("/p/java");
});

test("a fixed release with known vulnerabilities points to the clean one", async () => {
  const v = java();
  v.findings[0] = { ...v.findings[0], fixKnown: 2, cleanIn: "25.0.6" };
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  const go = (await screen.findByText(/^upgrade to/)).closest(".verdict-go")!;
  expect(go).toHaveTextContent(/^upgrade to 25\.0\.6/);
  const tile = screen.getByText("Fix").closest(".sig-tile")!;
  expect(tile.querySelector(".v")).toHaveTextContent("25.0.6");
});

test.each<[string, Partial<FindingRow>, string, string]>([
  [
    "prerelease",
    {},
    "no stable fix yet · 1.6.3-beta.11",
    "only in prerelease 1.6.3-beta.11",
  ],
  [
    "older line",
    { fixedIn: "1.5.9", nofixReason: "older-line" },
    "no fix for this line · 1.5.9",
    "fixed only in 1.5.9, an older line",
  ],
  [
    "no image",
    { fixedIn: "1.6.4", nofixReason: "noimage", nofixRelease: "1.6.5" },
    "no image yet · 1.6.5",
    "fixed in 1.6.5, no image yet",
  ],
  // An older hub sends no reason: read as unknown.
  [
    "unknown",
    { fixedIn: "1.7.0", nofixReason: undefined },
    "no fix yet · 1.7.0",
    "no release with the fix known",
  ],
])("no fix yet, %s: no upgrade to it", async (_, over, go, sub) => {
  const v = java();
  v.level = "nofix";
  v.findings = [bazarrFinding({ vulnId: "CVE-2026-114938", ...over })];
  getVulnMock.mockResolvedValue(v);
  render(<VulnPage id="CVE-2026-114938" />);
  expect(
    await screen.findByText("No fix yet", { selector: ".pills .do" }),
  ).toHaveClass("do-nofix");
  expect(screen.queryByText("Patch now", { selector: ".do" })).toBeNull();
  expect(screen.queryByText(/upgrade to/)).toBeNull();
  expect(document.querySelector(".verdict-go")).toHaveTextContent(go);
  expect(screen.getByText("Fix").closest(".sig-tile")).toHaveTextContent(sub);
});

test("an unknown vuln shows Not found, other errors a retry", async () => {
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
  getVulnMock.mockResolvedValue(java());
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("upgrade to 25.0.5.1")).toBeInTheDocument();
});

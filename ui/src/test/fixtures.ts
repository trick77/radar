// Builders for API rows in tests; each takes overrides for the fields a test cares about.
import type {
  FindingRow,
  HostImageRow,
  HostRow,
  Overview,
  ProductRow,
  RunningRow,
} from "../api/types";

// hoursAgo is a time h hours before now. Relative times floor to their unit,
// so fixtures shown as one sit mid-unit (0.21 h reads "12 min ago"): exactly
// on a boundary, a clock read a millisecond before the fixture was made
// floors to the unit below.
export const hoursAgo = (h: number) =>
  new Date(Date.now() - h * 3_600_000).toISOString();

export function running(over: Partial<RunningRow> = {}): RunningRow {
  return {
    version: "8.3.30",
    line: "8.3",
    hosts: 1,
    since: hoursAgo(100),
    support: "supported",
    eol: "2027-12-31T00:00:00Z",
    latestInLine: "8.3.37",
    latest: "8.6.0",
    behind: true,
    latestInLineCheck: null,
    latestCheck: null,
    reported: false,
    ...over,
  };
}

export function product(over: Partial<ProductRow> = {}): ProductRow {
  return {
    id: "php",
    name: "PHP",
    kind: "php",
    icon: "",
    note: "runtime",
    running: [running()],
    latest: "8.6.0",
    latestAt: null,
    counts: { now: 1, soon: 2, nofix: 0, watch: 0 },
    level: "now",
    newest: {
      vulnId: "CVE-2026-1",
      summary: "Memory corruption in stream filters",
      level: "now",
      firstSeen: hoursAgo(30),
    },
    baselined: true,
    latestCheck: null,
    checkScope: "full",
    ...over,
  };
}

// bazarr runs the latest stable release; its critical is fixed only in a
// beta, so there is nothing to patch to yet.
export function bazarr(over: Partial<ProductRow> = {}): ProductRow {
  return product({
    id: "bazarr",
    name: "Bazarr",
    kind: "github",
    note: "subtitles",
    running: [
      running({
        version: "1.6.2",
        line: "1.6",
        latestInLine: "1.6.2",
        latest: "1.6.2",
        behind: false,
      }),
    ],
    latest: "1.6.2",
    counts: { now: 0, soon: 0, nofix: 1, watch: 2 },
    level: "nofix",
    newest: {
      vulnId: "CVE-2026-7",
      summary: "Path traversal in subtitle upload",
      level: "nofix",
      firstSeen: hoursAgo(30),
    },
    ...over,
  });
}

// bazarrFinding is Bazarr's critical: patch now by its level, fixed only in a
// prerelease.
export function bazarrFinding(over: Partial<FindingRow> = {}): FindingRow {
  return finding({
    id: 7,
    vulnId: "CVE-2026-7",
    summary: "Path traversal in subtitle upload",
    productId: "bazarr",
    productName: "Bazarr",
    component: "bazarr",
    version: "1.6.2",
    running: "1.6.2",
    fixedIn: "1.6.3-beta.11",
    level: "now",
    action: "nofix",
    nofixReason: "prerelease",
    ...over,
  });
}

export function finding(over: Partial<FindingRow> = {}): FindingRow {
  return {
    id: 1,
    vulnId: "CVE-2026-1",
    summary: "Memory corruption in stream filters",
    productId: "php",
    productName: "PHP",
    component: "php",
    version: "8.3.30",
    running: "8.3.30",
    verdict: "affected",
    fixedIn: "8.3.36",
    cleanIn: "",
    fixKnown: null,
    level: "now",
    action: "now",
    triggers: ["kev"],
    signals: {
      severity: "critical",
      cvss: 9.8,
      kev: true,
      kevAdded: null,
      epss: 0.8612,
      exploit: true,
      redhat: "critical",
    },
    needs: "no login",
    firstSeen: hoursAgo(24 * 43 + 12),
    resolvedAt: null,
    muted: false,
    ...over,
  };
}

export function overview(over: Partial<Overview> = {}): Overview {
  return {
    generatedAt: hoursAgo(0.11),
    version: "dev",
    counts: { now: 1, soon: 2, nofix: 0, watch: 0 },
    products: [product()],
    trend: [{ week: "2026-11-30", now: 1, soon: 2, watch: 0 }],
    activity: [
      {
        at: hoursAgo(2.5),
        kind: "finding-new",
        productId: "php",
        vulnId: "CVE-2026-1",
        text: "CVE-2026-1 affects php 8.3.30",
      },
    ],
    sources: [
      {
        source: "osv",
        lastOk: hoursAgo(1.5),
        lastErr: null,
        error: "",
        healthy: true,
      },
    ],
    ...over,
  };
}

export function host(over: Partial<HostRow> = {}): HostRow {
  return {
    name: "web1",
    reportedName: "web1",
    agentVersion: "0.3.0",
    os: "debian 12",
    arch: "amd64",
    error: "",
    lastSeen: hoursAgo(0.21),
    state: "ok",
    images: 3,
    assigned: 2,
    unassigned: 1,
    ...over,
  };
}

export function hostImage(over: Partial<HostImageRow> = {}): HostImageRow {
  return {
    container: "litellm",
    runtime: "docker",
    socket: "/var/run/docker.sock",
    image: "ghcr.io/berriai/litellm:v1.98.1",
    digest:
      "sha256:4f7c2a9e1b3d5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8",
    versionLabel: "",
    version: "1.98.1",
    versionSource: "tag",
    product: { id: "litellm", name: "LiteLLM" },
    status: "assigned",
    lastSeen: hoursAgo(0.21),
    ...over,
  };
}

// Builders for API rows in tests; each takes overrides for the fields a test cares about.
import type {
  ComponentRow,
  Counts,
  Figures,
  FindingRow,
  HostImageRow,
  HostRow,
  Overview,
  ProductRow,
  RunningRow,
  RunningUpgrade,
  ScanState,
} from "../api/types";

// hoursAgo is a time h hours before now. Relative times floor to their unit,
// so fixtures shown as one sit mid-unit (0.21 h reads "12 min ago"): exactly
// on a boundary, a clock read a millisecond before the fixture was made
// floors to the unit below.
export const hoursAgo = (h: number) =>
  new Date(Date.now() - h * 3_600_000).toISOString();

export function upgrade(over: Partial<RunningUpgrade> = {}): RunningUpgrade {
  return {
    version: "8.3.37",
    level: "now",
    closes: 1,
    open: 1,
    components: [],
    componentsFirst: false,
    check: null,
    ...over,
  };
}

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
    manual: true,
    pending: false,
    upgrade: null,
    ...over,
  };
}

// product has nothing muted unless due says so.
export function product(over: Partial<ProductRow> = {}): ProductRow {
  const row: Omit<ProductRow, "due"> = {
    id: "php",
    name: "PHP",
    kind: "php",
    icon: "",
    note: "runtime",
    running: [
      running({
        upgrade: upgrade({ closes: 3, open: 3 }),
      }),
    ],
    latest: "8.6.0",
    latestAt: null,
    counts: { now: 1, soon: 2, nofix: 0, watch: 0 },
    level: "now",
    newest: {
      vulnId: "CVE-2026-1",
      summary: "Memory corruption in stream filters",
      level: "now",
      verdict: "affected",
      firstSeen: hoursAgo(30),
      triggers: ["kev"],
      fixedIn: "8.3.36",
    },
    shield: null,
    baselined: true,
    latestCheck: null,
    checkScope: "full",
    origin: "file",
    repo: "",
    image: "",
    scan: null,
    ...over,
  };
  return { due: row.newest, ...row };
}

// ownImage is a product made from one of our own images: no release lines,
// no upgrade targets, contents from its SBOM and package-lock.
export function ownImage(over: Partial<ProductRow> = {}): ProductRow {
  return product({
    id: "trick77-radar",
    name: "radar",
    kind: "image",
    note: "",
    origin: "image",
    repo: "trick77/radar",
    image: "ghcr.io/trick77/radar",
    running: [
      running({
        version: "0.9.0",
        line: "0.9",
        support: "unknown",
        eol: null,
        latestInLine: "",
        latest: "",
        behind: false,
        reported: true,
        manual: false,
      }),
    ],
    latest: "",
    counts: { now: 1, soon: 2, nofix: 1, watch: 3 },
    level: "now",
    newest: {
      vulnId: "GO-2026-1",
      summary: "Request smuggling in golang.org/x/net",
      level: "now",
      verdict: "affected",
      firstSeen: hoursAgo(30),
      triggers: ["kev"],
      fixedIn: "8.3.36",
    },
    scan: { complete: true, issues: [] },
    ...over,
  });
}

const zero: Counts = { now: 0, soon: 0, nofix: 0, watch: 0 };

function bundled(
  ecosystem: string,
  name: string,
  version: string,
  counts: Partial<Counts> = {},
): ComponentRow {
  return {
    name,
    role: "bundled",
    ecosystem,
    packages: [name],
    versions: [{ running: "0.9.0", version }],
    counts: { ...zero, ...counts },
  };
}

// ownComponents are an own image's 300 bundled components: 212 Go, 48 npm,
// 40 Debian:12; six of them have open findings.
export function ownComponents(): ComponentRow[] {
  const go = [
    bundled("Go", "golang.org/x/net", "v0.30.0", { now: 1 }),
    bundled("Go", "stdlib", "1.25.1", { soon: 1, watch: 1 }),
    bundled("Go", "golang.org/x/crypto", "v0.28.0", { watch: 1 }),
    ...Array.from({ length: 209 }, (_, i) =>
      bundled(
        "Go",
        `github.com/example/mod${String(i).padStart(3, "0")}`,
        `v1.${i}.0`,
      ),
    ),
  ];
  const npm = [
    bundled("npm", "npm:vite", "8.4.1", { nofix: 1 }),
    ...Array.from({ length: 47 }, (_, i) =>
      bundled("npm", `npm:pkg${String(i).padStart(2, "0")}`, `2.${i}.0`),
    ),
  ];
  const deb = [
    bundled("Debian:12", "deb:openssl", "3.0.17-1~deb12u2", { soon: 1 }),
    bundled("Debian:12", "deb:zlib1g", "1:1.2.13.dfsg-1", { watch: 1 }),
    ...Array.from({ length: 38 }, (_, i) =>
      bundled("Debian:12", `deb:lib${String(i).padStart(2, "0")}`, `1.${i}-1`),
    ),
  ];
  return [...deb, ...npm, ...go];
}

// scanNpmError: the SBOM is read, the package-lock could not be.
export const scanNpmError: ScanState = {
  complete: false,
  issues: [
    {
      part: "npm",
      status: "error",
      version: "0.9.0",
      reason: "package-lock.json: 404 Not Found",
    },
  ],
};

// scanSbomMissing: the image carries no SBOM attestation.
export const scanSbomMissing: ScanState = {
  complete: false,
  issues: [
    {
      part: "sbom",
      status: "missing",
      version: "0.9.0",
      reason: "no SBOM attestation in the image",
    },
  ],
};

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
      verdict: "affected",
      firstSeen: hoursAgo(30),
      triggers: ["critical"],
      fixedIn: "1.6.3-beta.11",
      nofixReason: "prerelease",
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
    ecosystem: "",
    package: "",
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
    exposure: {
      php: [
        {
          vulnId: "CVE-2026-1",
          action: "now",
          from: hoursAgo(24 * 43 + 12),
          to: null,
          muted: false,
        },
        {
          vulnId: "CVE-2026-0",
          action: "now",
          from: hoursAgo(24 * 90),
          to: hoursAgo(24 * 60),
          muted: false,
        },
      ],
    },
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
    network: {
      entries: 0,
      unchecked: 0,
      lastChecked: null,
      listings: [],
      ended: [],
      watched: [],
    },
    figures: figures(),
    ...over,
  };
}

// figures are of 30 days: two findings more than a week ago, three closed.
export function figures(over: Partial<Figures> = {}): Figures {
  const days = (n: number, v: number) => Array.from({ length: n }, () => v);
  return {
    hosts: { total: 4, reporting: 4, containers: 61 },
    open: [...days(22, 1), 1, ...days(7, 3)],
    closed: [...days(10, 0), 1, ...days(9, 0), 2, ...days(9, 0)],
    closedMedianHours: 75,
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
    composeProject: "",
    ...over,
  };
}

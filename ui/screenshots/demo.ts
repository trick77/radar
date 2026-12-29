// The invented world on the README's screenshots. Every vulnerability is made
// up: its id has the year 2099, which no real CVE can carry. Addresses are of
// the documentation ranges, hosts and images under example.com. Times are
// relative to the run, so the pages read the same each time.
import type {
  Counts,
  ExposureRow,
  FindingRow,
  ListingRow,
  NewestFinding,
  Overview,
  ProductRow,
  RunningRow,
  Signals,
  SourceRow,
  VulnDetail,
} from "../src/api/types.ts";
import {
  figures,
  finding,
  hoursAgo,
  overview as baseOverview,
  product,
  running,
  upgrade,
} from "../src/test/fixtures.ts";

type Me = { name: string };

export const me: Me = { name: "demo" };

const daysAgo = (d: number) => hoursAgo(d * 24);

// The vulnerability on top of the overview, and the one on its own page.
export const topVuln = "CVE-2099-10432";
const topSummary =
  "SQL injection in the comment search lets anyone read the database";

function open(
  vulnId: string,
  action: ExposureRow["action"],
  days: number,
): ExposureRow {
  return { vulnId, action, from: daysAgo(days), to: null, muted: false };
}

function closed(vulnId: string, from: number, to: number): ExposureRow {
  return {
    vulnId,
    action: "soon",
    from: daysAgo(from),
    to: daysAgo(to),
    muted: false,
  };
}

const exposure: Record<string, ExposureRow[]> = {
  wordpress: [
    open(topVuln, "now", 1.3),
    open("CVE-2099-10377", "soon", 9.4),
    open("CVE-2099-10218", "watch", 20.2),
    closed("CVE-2099-10041", 40.1, 37.3),
  ],
  litellm: [
    open("CVE-2099-10409", "now", 5.4),
    open("CVE-2099-10391", "watch", 8.1),
  ],
  "spring-boot": [
    open("CVE-2099-10415", "soon", 4.5),
    open("CVE-2099-10362", "soon", 11.2),
    open("CVE-2099-10183", "watch", 24.6),
  ],
  php: [
    open("CVE-2099-10294", "soon", 17.3),
    open("CVE-2099-10295", "watch", 17.3),
    open("CVE-2099-10120", "watch", 29.8),
  ],
  moodle: [
    open("CVE-2099-10388", "nofix", 8.7),
    open("CVE-2099-10207", "watch", 21.5),
  ],
  "example-shop": [
    open("CVE-2099-10398", "watch", 7.2),
    open("CVE-2099-10351", "watch", 12.4),
    open("CVE-2099-10276", "watch", 18.9),
  ],
  traefik: [closed("CVE-2099-10336", 14.2, 12.6)],
};

function countsOf(rows: ExposureRow[]): Counts {
  const counts: Counts = { now: 0, soon: 0, nofix: 0, watch: 0 };
  for (const r of rows) if (r.to === null) counts[r.action]++;
  return counts;
}

// newest is the finding a product stands for: its first exposure row.
function newest(
  id: string,
  summary: string,
  triggers: string[],
  fixedIn: string,
  over: Partial<NewestFinding> = {},
): NewestFinding {
  const top = exposure[id][0];
  return {
    vulnId: top.vulnId,
    summary,
    level: top.action,
    verdict: "affected",
    firstSeen: top.from,
    triggers,
    fixedIn,
    ...over,
  };
}

// runs is a version reported by hosts, the latest one unless over says so.
function runs(
  version: string,
  hosts: number,
  over: Partial<RunningRow> = {},
): RunningRow {
  return running({
    version,
    line: version.split(".").slice(0, 2).join("."),
    hosts,
    since: daysAgo(34),
    latestInLine: version,
    latest: version,
    behind: false,
    reported: true,
    manual: false,
    ...over,
  });
}

function item(
  over: Partial<ProductRow> & Pick<ProductRow, "id" | "name" | "kind">,
): ProductRow {
  const top = over.newest ?? null;
  return product({
    note: "",
    latest: over.running?.[0].latest ?? "",
    counts: countsOf(exposure[over.id] ?? []),
    level: top?.level ?? "clear",
    newest: null,
    due: top,
    ...over,
  });
}

const products: ProductRow[] = [
  item({
    id: "wordpress",
    name: "WordPress",
    kind: "wordpress",
    running: [
      runs("7.1.5", 2, {
        latestInLine: "7.1.6",
        latest: "7.1.6",
        behind: true,
        upgrade: upgrade({ version: "7.1.6", closes: 3, open: 3 }),
      }),
    ],
    newest: newest("wordpress", topSummary, ["kev", "critical"], "7.1.6"),
  }),
  item({
    id: "litellm",
    name: "LiteLLM",
    kind: "pypi",
    running: [
      runs("1.98.1", 1, {
        latestInLine: "1.98.4",
        latest: "1.98.4",
        behind: true,
        upgrade: upgrade({ version: "1.98.4", closes: 2, open: 2 }),
      }),
    ],
    newest: newest(
      "litellm",
      "Proxy hands out stored provider keys to any signed-in user",
      ["exploit"],
      "1.98.3",
    ),
  }),
  item({
    id: "spring-boot",
    name: "Spring Boot",
    kind: "maven-boot",
    running: [
      runs("3.4.0", 3, {
        latestInLine: "3.4.2",
        latest: "3.4.2",
        behind: true,
        upgrade: upgrade({
          version: "3.4.2",
          level: "soon",
          closes: 2,
          open: 3,
        }),
      }),
    ],
    newest: newest(
      "spring-boot",
      "Tomcat keeps a request body in memory after the client hung up",
      ["high"],
      "3.4.2",
    ),
  }),
  item({
    id: "php",
    name: "PHP",
    kind: "php",
    running: [
      runs("8.3.30", 2, {
        latestInLine: "8.3.31",
        latest: "8.3.31",
        behind: true,
        upgrade: upgrade({
          version: "8.3.31",
          level: "soon",
          closes: 3,
          open: 3,
        }),
      }),
    ],
    newest: newest(
      "php",
      "Heap overflow when a stream filter reads a crafted archive",
      ["high"],
      "8.3.31",
    ),
  }),
  item({
    id: "moodle",
    name: "Moodle",
    kind: "packagist",
    running: [runs("4.5.15", 1)],
    newest: newest(
      "moodle",
      "Stored script in a quiz title runs for every teacher",
      ["high"],
      "",
      { nofixReason: "unknown" },
    ),
  }),
  item({
    id: "example-shop",
    name: "shop",
    kind: "image",
    origin: "image",
    repo: "example/shop",
    image: "registry.example.com/shop",
    running: [
      runs("2.14.0", 2, {
        support: "unknown",
        eol: null,
        latestInLine: "",
        latest: "",
      }),
    ],
    newest: newest(
      "example-shop",
      "Slow parsing of long header lines in a bundled library",
      [],
      "",
    ),
    scan: { complete: true, issues: [] },
  }),
  item({
    id: "java",
    name: "Java 25",
    kind: "jdk",
    running: [runs("25.0.4", 3)],
  }),
  item({
    id: "traefik",
    name: "Traefik",
    kind: "go",
    running: [runs("3.6.2", 4)],
  }),
  item({
    id: "nginx",
    name: "nginx",
    kind: "github",
    running: [runs("1.29.4", 2)],
  }),
  item({
    id: "sonarr",
    name: "Sonarr",
    kind: "github",
    running: [runs("4.0.16", 1)],
  }),
];

const listed = "203.0.113.24";

const listing: ListingRow = {
  id: 1,
  subject: listed,
  names: ["mail.example.com"],
  entryIds: [1],
  feeds: ["blocklist_de", "cins"].map((feed) => ({
    feed,
    detail: "",
    firstSeen: daysAgo(3.2),
    lastSeen: hoursAgo(0.4),
    goneAt: null,
  })),
  firstSeen: daysAgo(3.2),
  lastSeen: hoursAgo(0.4),
  resolvedAt: null,
  muted: false,
  muteToken: "demo",
  network: null,
};

const ended: ListingRow = {
  ...listing,
  id: 2,
  subject: "198.51.100.7",
  names: [],
  entryIds: [2],
  feeds: [{ ...listing.feeds[0], goneAt: daysAgo(24.3) }],
  firstSeen: daysAgo(26.5),
  lastSeen: daysAgo(24.3),
  resolvedAt: daysAgo(24.3),
};

const sources: SourceRow[] = [
  "osv",
  "ghsa",
  "nvd",
  "openjdk",
  "wpvuln",
  "kev",
  "epss",
  "redhat",
  "endoflife",
].map((source) => ({
  source,
  lastOk: hoursAgo(0.12),
  lastErr: null,
  error: "",
  healthy: true,
}));

const counts = countsOf(Object.values(exposure).flat());
const openNow = counts.now + counts.soon + counts.nofix + counts.watch;

export const overview: Overview = baseOverview({
  counts,
  products,
  exposure,
  activity: [
    {
      at: hoursAgo(31.2),
      kind: "finding-new",
      productId: "wordpress",
      vulnId: topVuln,
      text: `${topVuln} affects wordpress 7.1.5 (now)`,
    },
    {
      at: daysAgo(2.1),
      kind: "release",
      productId: "wordpress",
      vulnId: "",
      text: "WordPress 7.1.6 released",
    },
    {
      at: daysAgo(3.2),
      kind: "listing-new",
      productId: "",
      vulnId: "",
      text: `${listed} listed on blocklist_de`,
    },
    {
      at: daysAgo(4.5),
      kind: "finding-new",
      productId: "spring-boot",
      vulnId: "CVE-2099-10415",
      text: "CVE-2099-10415 affects tomcat 10.1.34 (soon)",
    },
    {
      at: daysAgo(4.9),
      kind: "level-up",
      productId: "litellm",
      vulnId: "CVE-2099-10409",
      text: "CVE-2099-10409 on litellm 1.98.1 rose from soon to now",
    },
    {
      at: daysAgo(5.4),
      kind: "finding-new",
      productId: "litellm",
      vulnId: "CVE-2099-10409",
      text: "CVE-2099-10409 affects litellm 1.98.1 (soon)",
    },
    {
      at: daysAgo(12.6),
      kind: "finding-resolved",
      productId: "traefik",
      vulnId: "CVE-2099-10336",
      text: "CVE-2099-10336 no longer affects traefik 3.6.1",
    },
  ],
  sources,
  network: {
    entries: 4,
    unchecked: 0,
    lastChecked: hoursAgo(0.4),
    listings: [listing],
    ended: [ended],
    watched: [
      {
        id: 1,
        value: "mail.example.com",
        standing: "listed",
        feeds: 2,
        addresses: [
          { address: listed, standing: "listed", feeds: 2 },
          { address: "2001:db8:24::25", standing: "clean", feeds: 0 },
        ],
      },
      {
        id: 2,
        value: "198.51.100.7",
        standing: "clean",
        feeds: 0,
        addresses: [],
      },
      {
        id: 3,
        value: "203.0.113.128/28",
        standing: "clean",
        feeds: 0,
        addresses: [],
      },
      {
        id: 4,
        value: "www.example.com",
        standing: "clean",
        feeds: 0,
        addresses: [{ address: "198.51.100.40", standing: "clean", feeds: 0 }],
      },
    ],
  },
  figures: figures({
    hosts: { total: 6, reporting: 6, containers: 48 },
    open: [
      6,
      6,
      7,
      7,
      7,
      8,
      9,
      9,
      10,
      9,
      9,
      10,
      12,
      12,
      12,
      11,
      11,
      12,
      13,
      12,
      13,
      15,
      12,
      13,
      13,
      14,
      14,
      15,
      15,
      openNow,
    ],
    closed: [
      0, 1, 0, 0, 2, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 3, 0, 1,
      0, 0, 1, 0, 0,
    ],
    closedMedianHours: 61,
  }),
});

const signals: Signals = {
  severity: "critical",
  cvss: 9.8,
  kev: true,
  kevAdded: hoursAgo(26),
  epss: 0.38,
  exploit: false,
  redhat: "none",
};

const topFinding: FindingRow = finding({
  vulnId: topVuln,
  summary: topSummary,
  productId: "wordpress",
  productName: "WordPress",
  component: "wordpress",
  ecosystem: "WordPress",
  package: "core",
  version: "7.1.5",
  running: "7.1.5",
  fixedIn: "7.1.6",
  fixRelease: "7.1.6",
  fixKnown: 0,
  triggers: ["kev", "critical"],
  signals,
  firstSeen: exposure.wordpress[0].from,
});

const model = "glm-5.3-flash";

export const vuln: VulnDetail = {
  id: topVuln,
  aliases: [],
  title: "",
  summary: topSummary,
  details: "",
  published: daysAgo(1.9),
  modified: hoursAgo(26),
  cwes: ["CWE-89"],
  vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  signals,
  level: "now",
  triggers: ["kev", "critical"],
  plain: {
    text: "The search in the comment list passes what a visitor types to the database without checking it. Anyone who can open the site can read its content that way, the accounts and their password hashes included. No account is needed, and the release with the fix is out.",
    model,
    at: hoursAgo(30),
  },
  needs: {
    text: "Access to the site over the network, nothing else: no account, no click by anybody. Sites that have comments switched off are affected too.",
    model,
    at: hoursAgo(30),
  },
  records: [
    {
      source: "wpvuln",
      sourceId: topVuln,
      url: "https://example.com/advisories/10432",
      severity: "critical",
      cvss: 9.8,
      vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      published: daysAgo(1.9),
      modified: hoursAgo(26),
      withdrawn: false,
      affected: [
        {
          ecosystem: "WordPress",
          package: "core",
          ranges: [
            { introduced: "7.1.0", fixed: "7.1.6", lastAffected: "" },
            { introduced: "7.0.0", fixed: "7.0.11", lastAffected: "" },
          ],
          versions: [],
        },
      ],
    },
  ],
  findings: [topFinding],
  timeline: [
    { at: daysAgo(1.9), kind: "published", text: "Published" },
    {
      at: hoursAgo(31.2),
      kind: "found",
      text: "Found in WordPress 7.1.5",
    },
    { at: hoursAgo(26), kind: "kev", text: "Added to CISA KEV" },
    {
      at: hoursAgo(24.4),
      kind: "alert",
      text: "Alert sent: Patch now: WordPress 7.1.5",
    },
  ],
};

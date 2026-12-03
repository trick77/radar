// The JSON the backend answers under /api/v1 (backend/internal/httpapi/dto.go).
// Times are RFC 3339 in UTC.

export type Level = "now" | "soon" | "watch";

export type Severity = "none" | "low" | "medium" | "high" | "critical";

export type Counts = { now: number; soon: number; watch: number };

export type Signals = {
  severity: Severity;
  cvss: number | null;
  kev: boolean;
  kevAdded: string | null;
  epss: number | null;
  exploit: boolean;
  redhat: Severity;
};

export type FindingRow = {
  id: number;
  vulnId: string;
  summary: string;
  productId: string;
  productName: string;
  component: string;
  version: string;
  running: string;
  verdict: "affected" | "unknown";
  fixedIn: string;
  level: Level;
  triggers: string[];
  signals: Signals;
  needs: string;
  firstSeen: string;
  resolvedAt: string | null;
  muted: boolean;
};

export type RunningRow = {
  version: string;
  line: string;
  hosts: number;
  since: string;
  support: "supported" | "ending" | "eol" | "unknown";
  eol: string | null;
  latestInLine: string;
  latest: string;
  behind: boolean;
};

export type ProductRow = {
  id: string;
  name: string;
  kind: string;
  icon: string;
  note: string;
  running: RunningRow[];
  latest: string;
  latestAt: string | null;
  counts: Counts;
  level: Level | "clear";
  newest: {
    vulnId: string;
    summary: string;
    level: Level;
    firstSeen: string;
  } | null;
  baselined: boolean;
};

// TrendPoint.week is the Monday of an ISO week, 2006-01-02.
export type TrendPoint = {
  week: string;
  now: number;
  soon: number;
  watch: number;
};

export type ActivityRow = {
  at: string;
  kind: string;
  productId: string;
  vulnId: string;
  text: string;
};

export type SourceRow = {
  source: string;
  lastOk: string | null;
  lastErr: string | null;
  error: string;
  healthy: boolean;
};

export type Overview = {
  generatedAt: string;
  version: string;
  counts: Counts;
  products: ProductRow[];
  trend: TrendPoint[];
  activity: ActivityRow[];
  sources: SourceRow[];
};

export type FindingList = { findings: FindingRow[] };

export type ComponentRow = {
  name: string;
  role: "self" | "managed" | "plugin";
  packages: string[];
  versions: { running: string; version: string }[];
  counts: Counts;
};

export type LineRow = {
  line: string;
  latest: string;
  eol: string | null;
  support: RunningRow["support"];
  lts: boolean;
  running: boolean;
};

export type ProductDetail = {
  product: ProductRow;
  components: ComponentRow[];
  lines: LineRow[];
  findings: FindingRow[];
  resolved: FindingRow[];
  trend: TrendPoint[];
};

export type RecordRow = {
  source: string;
  sourceId: string;
  url: string;
  severity: Signals["severity"];
  cvss: number | null;
  vector: string;
  published: string | null;
  modified: string | null;
  withdrawn: boolean;
  affected: {
    ecosystem: string;
    package: string;
    ranges: { introduced: string; fixed: string; lastAffected: string }[];
    versions: string[];
  }[];
};

export type TimelineRow = { at: string; kind: string; text: string };

export type TextRow = { text: string; model: string; at: string };

export type VulnDetail = {
  id: string;
  aliases: string[];
  summary: string;
  details: string;
  published: string | null;
  modified: string | null;
  cwes: string[];
  vector: string;
  signals: Signals;
  level: Level | "clear";
  triggers: string[];
  plain: TextRow | null;
  needs: TextRow | null;
  records: RecordRow[];
  findings: FindingRow[];
  timeline: TimelineRow[];
};

export type MuteState = {
  finding: FindingRow;
  muted: boolean;
  mutedAt: string | null;
  note: string;
};

export type MuteAction = "mute" | "unmute";

// FindingParams filters getFindings; every field is optional.
export type FindingParams = {
  product?: string;
  level?: Level;
  q?: string;
  resolved?: boolean;
};

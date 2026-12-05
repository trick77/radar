// A vulnerability: what it is, whether it hits what you run, the signals
// behind the verdict, the affected versions and where it was reported.
import type { ReactNode } from "react";

import { getVuln } from "../api/client";
import type {
  Action,
  FindingRow,
  RecordRow,
  TextRow,
  VulnDetail,
} from "../api/types";
import { Cell } from "../components/Cell";
import { Empty, SkeletonRows } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { epssText } from "../components/FindingsTable";
import {
  findingAction,
  LevelBadge,
  levelLabel,
} from "../components/LevelBadge";
import { isNotFound, NotFound } from "../components/NotFound";
import { formatDate } from "../components/RelTime";
import { SeverityChip } from "../components/SignalChips";
import { SignalTile, type Tone } from "../components/SignalTile";
import { Timeline } from "../components/Timeline";
import {
  noFixWords,
  type Upgrade,
  UpgradeCell,
  upgradeFor,
} from "../components/Upgrade";
import {
  drawable,
  inRange,
  isVersion,
  lowestVersion,
  VersionBar,
} from "../components/VersionBar";
import { useApi } from "../data";
import { Link, sep, usePageTitle } from "../router";
import { rowClick } from "./Overview";

// A summary this long reads as a paragraph, not as a heading.
const titleMax = 160;

const triggerWords: Record<string, string> = {
  compromised: "the release itself is compromised",
  kev: "exploited in the wild",
  exploit: "public exploit",
  critical: "critical severity",
  epss: "likely to be exploited",
  high: "high severity",
};

// verdictText says the level and why in words: "Patch now: exploited in the
// wild, critical severity".
export function verdictText(
  level: Action | "clear",
  triggers: string[],
  open: number,
): string {
  if (level === "clear" || open === 0) return "Nothing running is affected";
  const words = triggers.map((t) => triggerWords[t] ?? t);
  if (words.length === 0) return `${levelLabel[level]}: no urgent signal`;
  return `${levelLabel[level]}: ${words.join(", ")}`;
}

// Fix is the upgrade the page names. version is set only when every finding
// counted agrees on it; perVersion counts the different upgrades when they do
// not (each running version then needs its own).
export interface Fix {
  version: string;
  perVersion: number;
}

// fixFor reads the fix of the open findings when there are, else of all.
export function fixFor(findings: FindingRow[]): Fix {
  const open = findings.filter((f) => f.resolvedAt === null);
  const fixes = [
    ...new Set((open.length > 0 ? open : findings).map((f) => f.fixedIn)),
  ];
  if (fixes.length > 1) return { version: "", perVersion: fixes.length };
  return { version: lowestVersion(fixes), perVersion: 0 };
}

// upgradeOf is the upgrade to name for a fix agreed on: the findings behind it
// share fixedIn, a clean release counts only when they all name the same one.
export function upgradeOf(findings: FindingRow[], fix: Fix): Upgrade {
  if (!fix.version) return { target: "", note: "" };
  const open = findings.filter((f) => f.resolvedAt === null);
  const rows = (open.length > 0 ? open : findings).filter(
    (f) => f.fixedIn === fix.version,
  );
  const known = Math.max(0, ...rows.map((f) => f.fixKnown ?? 0));
  const cleans = [...new Set(rows.map((f) => f.cleanIn))];
  return upgradeFor(fix.version, cleans.length === 1 ? cleans[0] : "", known);
}

// waitingFix is a finding behind the fix agreed on when that fix is no
// upgrade target: every finding it covers has no stable release to patch to
// (a prerelease, an older line, no image yet, none known). Its nofixReason is
// the one they share, unknown when they differ. Null when there is a stable
// fix to name, or no single fix.
export function waitingFix(
  findings: FindingRow[],
  fix: Fix,
): FindingRow | null {
  if (!fix.version) return null;
  const open = findings.filter((f) => f.resolvedAt === null);
  const rows = (open.length > 0 ? open : findings).filter(
    (f) => f.fixedIn === fix.version,
  );
  if (rows.length === 0 || rows.some((f) => findingAction(f) !== "nofix"))
    return null;
  const reasons = new Set(rows.map((f) => f.nofixReason ?? "unknown"));
  return {
    ...rows[0],
    nofixReason: reasons.size === 1 ? rows[0].nofixReason : "unknown",
  };
}

// fixTile is the Fix tile's value, caption and tone.
function fixTile(
  fix: Fix,
  up: Upgrade,
  waiting: FindingRow | null,
): [string, ReactNode, Tone] {
  if (fix.perVersion > 0)
    return [
      "per version",
      `${fix.perVersion} different upgrades, see below`,
      "ok",
    ];
  if (!fix.version) return ["no fix yet", "no fixed release known", ""];
  if (waiting) {
    const w = noFixWords(
      waiting.nofixReason,
      fix.version,
      waiting.nofixRelease,
    );
    return [w.text, w.sub, ""];
  }
  if (!up.note) return [fix.version, "fixed release for you", "ok"];
  if (up.target !== fix.version)
    return [up.target, <span className="warn-t">{up.note}</span>, "ok"];
  return [
    fix.version,
    <>
      fixed release for you; <span className="warn-t">{up.note}</span>
    </>,
    "warn",
  ];
}

const severityTone: Record<string, Tone> = {
  critical: "bad",
  high: "warn",
  medium: "warn",
};

function Signals({ v }: { v: VulnDetail }) {
  const s = v.signals;
  const fix = fixFor(v.findings);
  const [fixValue, fixCaption, fixTone] = fixTile(
    fix,
    upgradeOf(v.findings, fix),
    waitingFix(v.findings, fix),
  );
  const score = s.cvss === null ? "" : `${s.cvss.toFixed(1)} `;
  return (
    <div className="panel sig">
      <SignalTile
        label="Severity"
        value={s.severity === "none" ? "unknown" : `${score}${s.severity}`}
        tone={severityTone[s.severity] ?? ""}
      >
        {s.redhat !== "none" && s.redhat !== s.severity
          ? `Red Hat rates it ${s.redhat}`
          : s.cvss === null
            ? "no CVSS score"
            : "CVSS base score"}
      </SignalTile>
      <SignalTile
        label="Known exploited"
        value={s.kev ? "listed" : "not listed"}
        tone={s.kev ? "bad" : ""}
      >
        {s.kev && s.kevAdded
          ? `in CISA KEV since ${formatDate(s.kevAdded)}`
          : "CISA KEV catalogue"}
      </SignalTile>
      <SignalTile
        label="Public exploit"
        value={s.exploit ? "yes" : "none known"}
        tone={s.exploit ? "bad" : ""}
      >
        exploit code or proof of concept
      </SignalTile>
      <SignalTile
        label="Likelihood (EPSS)"
        value={epssText(s.epss)}
        tone={s.epss !== null && s.epss >= 0.5 ? "bad" : ""}
      >
        {s.epss === null
          ? "no score yet"
          : "chance of exploitation within 30 days"}
      </SignalTile>
      <SignalTile label="Fix" value={fixValue} tone={fixTone}>
        {fixCaption}
      </SignalTile>
    </div>
  );
}

function Verdict({ v }: { v: VulnDetail }) {
  const open = v.findings.filter((f) => f.resolvedAt === null);
  const fix = fixFor(v.findings);
  const up = upgradeOf(v.findings, fix);
  const pre = waitingFix(v.findings, fix);
  const tone = open.length === 0 ? "clear" : v.level;
  return (
    <div className={`verdict verdict-${tone}`}>
      <b>{verdictText(v.level, v.triggers, open.length)}</b>
      {open.length > 0 && (
        <span className="text-ink-soft">
          {open
            .map((f) => `${f.productName} ${f.running}`)
            .filter((s, i, all) => all.indexOf(s) === i)
            .join(", ")}{" "}
          {open.length === 1 ? "is" : "are"} affected
        </span>
      )}
      {open.length > 0 && pre && (
        // A fix that is no upgrade target: said like the fix cell.
        <span className="verdict-go">
          <UpgradeCell f={pre} />
        </span>
      )}
      {open.length > 0 && fix.version && !pre && (
        <span className="verdict-go">
          upgrade to {up.target}
          {up.note && (
            <span className="l2 warn-t font-sans">
              {up.target === fix.version
                ? `${fix.version} ${up.note}`
                : up.note}
            </span>
          )}
        </span>
      )}
      {open.length > 0 && fix.perVersion > 0 && (
        <span className="verdict-go">see the upgrade per version below</span>
      )}
    </div>
  );
}

function Generated({ row }: { row: TextRow }) {
  return (
    <span className="l2 mt-2">
      Summarised by {row.model}, {formatDate(row.at)}. Check the sources below.
    </span>
  );
}

function AffectsYou({ findings }: { findings: FindingRow[] }) {
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Action</th>
            <th>Product</th>
            <th>Component</th>
            <th>Running</th>
            <th>Verdict</th>
            <th>Upgrade</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => {
            const to = `/p/${encodeURIComponent(f.productId)}`;
            return (
              <tr
                key={f.id}
                className={`go${f.resolvedAt || f.muted ? " quiet" : ""}`}
                onClick={rowClick(to)}
              >
                <Cell label="Action">
                  <LevelBadge level={findingAction(f)} />
                </Cell>
                <Cell className="cell-head">
                  <Link className="lnk" to={to}>
                    {f.productName}
                  </Link>
                </Cell>
                <Cell label="Component">
                  {f.component} <span className="code">{f.version}</span>
                </Cell>
                <Cell label="Running" className="ver">
                  {f.running}
                </Cell>
                <Cell label="Verdict">
                  {f.resolvedAt
                    ? `resolved ${formatDate(f.resolvedAt)}`
                    : f.verdict === "affected"
                      ? "affected"
                      : "unverified"}
                  {f.muted && <span className="text-muted">, muted</span>}
                </Cell>
                <Cell label="Upgrade" className="ver">
                  <UpgradeCell f={f} />
                </Cell>
              </tr>
            );
          })}
        </tbody>
      </table>
      {findings.length === 0 && <Empty>Nothing you run is affected.</Empty>}
    </div>
  );
}

function uniq(xs: string[]): string[] {
  return xs.filter((x, i) => x !== "" && xs.indexOf(x) === i);
}

type Pkg = RecordRow["affected"][number];

// byPackage merges the entries of one package: OSV lists a package once per
// range, and its ranges belong on one axis.
export function byPackage(affected: Pkg[]): Pkg[] {
  const out: Pkg[] = [];
  for (const a of affected) {
    const same = out.find(
      (o) => o.package === a.package && o.ecosystem === a.ecosystem,
    );
    if (same) {
      same.ranges = [...same.ranges, ...a.ranges];
      same.versions = [...same.versions, ...a.versions];
    } else {
      out.push({ ...a, ranges: [...a.ranges], versions: [...a.versions] });
    }
  }
  return out;
}

// runningFor is, per package, the versions in use that a finding ties to it:
// by the component's name in the package name (tomcat in
// org.apache.tomcat.embed:tomcat-embed-core), else, when no package carries a
// component's name (temurin-25 for java), by the version falling into the
// package's ranges.
export function runningFor(pkgs: Pkg[], findings: FindingRow[]): string[][] {
  const open = findings.filter((f) => f.resolvedAt === null);
  const byName = pkgs.map((a) =>
    uniq(
      open
        .filter((f) =>
          a.package.toLowerCase().includes(f.component.toLowerCase()),
        )
        .map((f) => f.version),
    ),
  );
  if (byName.some((vs) => vs.length > 0)) return byName;
  return pkgs.map((a) =>
    uniq(
      open
        .filter(
          (f) =>
            isVersion(f.version) &&
            drawable(a.ranges, [f.version]) &&
            a.ranges.some((r) => inRange(f.version, r)),
        )
        .map((f) => f.version),
    ),
  );
}

function Affected({ v }: { v: VulnDetail }) {
  const recs = v.records.filter((r) => r.affected.length > 0);
  if (recs.length === 0) {
    return (
      <div className="panel">
        <Empty>No source lists affected versions.</Empty>
      </div>
    );
  }
  return (
    <div className="panel">
      {recs.map((rec) => {
        const pkgs = byPackage(rec.affected);
        const running = runningFor(pkgs, v.findings);
        return (
          <div key={`${rec.source}-${rec.sourceId}`} className="range-rec">
            <div className="range-src">
              {rec.source}
              {sep}
              <span className="code">{rec.sourceId}</span>
              {rec.withdrawn && (
                <span className="pill pill-faint plain">withdrawn</span>
              )}
            </div>
            {pkgs.map((a, i) => (
              <VersionBar
                key={`${a.package}-${i}`}
                pkg={a.package}
                ecosystem={a.ecosystem}
                ranges={a.ranges}
                versions={a.versions}
                running={running[i]}
              />
            ))}
          </div>
        );
      })}
      <div className="range-legend">
        <span>
          <span className="sw sw-now" aria-hidden="true" />
          affected
        </span>
        <span>
          <span className="sw sw-fix" aria-hidden="true" />
          first fixed release
        </span>
        <span>
          <span className="sw sw-you" aria-hidden="true" />
          your version
        </span>
      </div>
    </div>
  );
}

// safeUrl is url when it is a web address; anything else is not linked.
function safeUrl(url: string): string | undefined {
  return /^https?:\/\//i.test(url) ? url : undefined;
}

function Sources({ records }: { records: RecordRow[] }) {
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Source</th>
            <th>Record</th>
            <th>Severity</th>
            <th>Published</th>
            <th>Modified</th>
          </tr>
        </thead>
        <tbody>
          {records.map((r) => {
            const url = safeUrl(r.url);
            return (
              <tr
                key={`${r.source}-${r.sourceId}`}
                className={r.withdrawn ? "quiet" : undefined}
              >
                <Cell className="cell-head">{r.source}</Cell>
                <Cell label="Record">
                  {url ? (
                    <a
                      className="ext code"
                      href={url}
                      target="_blank"
                      rel="noreferrer noopener"
                    >
                      {r.sourceId}
                    </a>
                  ) : (
                    <span className="code">{r.sourceId}</span>
                  )}
                  {r.withdrawn && (
                    <span className="pill pill-faint plain ml-2">
                      withdrawn
                    </span>
                  )}
                </Cell>
                <Cell label="Severity">
                  <span className="pills">
                    <SeverityChip severity={r.severity} />
                    {r.cvss !== null && (
                      <span className="text-muted">{r.cvss.toFixed(1)}</span>
                    )}
                    {r.severity === "none" && r.cvss === null && (
                      <span className="text-faint">{"—"}</span>
                    )}
                  </span>
                </Cell>
                <Cell label="Published" className="whitespace-nowrap">
                  {r.published ? formatDate(r.published) : "—"}
                </Cell>
                <Cell label="Modified" className="whitespace-nowrap">
                  {r.modified ? formatDate(r.modified) : "—"}
                </Cell>
              </tr>
            );
          })}
        </tbody>
      </table>
      {records.length === 0 && <Empty>No source record yet.</Empty>}
    </div>
  );
}

function Head({ v }: { v: VulnDetail }) {
  const long = !v.summary || v.summary.length > titleMax;
  return (
    <>
      <h1 className="title">{long ? v.id : v.summary}</h1>
      <div className="pills">
        <LevelBadge level={v.level} />
        {!long && <span className="pill plain code">{v.id}</span>}
        {v.aliases.map((a) => (
          <span key={a} className="pill plain code">
            {a}
          </span>
        ))}
        {v.cwes.map((c) => (
          <span key={c} className="pill plain pill-faint">
            {c}
          </span>
        ))}
      </div>
      {long && v.summary && <p className="lead">{v.summary}</p>}
    </>
  );
}

function Body({ v }: { v: VulnDetail }) {
  const showDetails =
    v.details.trim() !== "" && v.details.trim() !== v.summary.trim();
  return (
    <>
      <Head v={v} />
      <Verdict v={v} />

      <h2 className="h2">
        Signals <small>the strongest one sets the action</small>
      </h2>
      <Signals v={v} />

      <h2 className="h2">
        Affects you <small>findings against what you run</small>
      </h2>
      <AffectsYou findings={v.findings} />

      <div className="grid2">
        <section className="min-w-0">
          {v.plain && (
            <>
              <h2 className="h2">In plain words</h2>
              <div className="llmbox">{v.plain.text}</div>
              <Generated row={v.plain} />
            </>
          )}
          {v.needs && (
            <>
              <h2 className="h2">What an attacker needs</h2>
              <div className="llmbox">{v.needs.text}</div>
              <Generated row={v.needs} />
            </>
          )}
          {showDetails && (
            <>
              <h2 className="h2">
                Advisory text <small>as the source wrote it</small>
              </h2>
              <div className="panel pad details">{v.details}</div>
            </>
          )}
          <h2 className="h2">
            Affected versions <small>per source and package</small>
          </h2>
          <Affected v={v} />
        </section>
        <section className="min-w-0">
          <h2 className="h2">Timeline</h2>
          <div className="panel">
            <Timeline rows={v.timeline} />
          </div>
        </section>
      </div>

      <h2 className="h2">
        Sources <small>open the original</small>
      </h2>
      <Sources records={v.records} />
    </>
  );
}

export function VulnPage({ id }: { id: string }) {
  const { data, error, reload } = useApi(async () => getVuln(id), [id]);
  const missing = !data && isNotFound(error);
  usePageTitle(missing ? "Not found" : (data?.id ?? id));
  if (missing) return <NotFound what="vulnerability" />;
  return (
    <>
      <div className="crumb">
        <Link to="/">Overview</Link> / {data?.id ?? id}
      </div>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? (
        <Body v={data} />
      ) : (
        <>
          <h1 className="title">{id}</h1>
          <div className="panel">
            <table className="t">
              <tbody>
                <SkeletonRows cols={4} rows={4} />
              </tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}

// A vulnerability: what it is in plain words, what to do about it, where your
// version stands, why it matters, and where it was reported.
import { Fragment, useState } from "react";

import { getVuln } from "../api/client";
import type {
  Action,
  FindingRow,
  RecordRow,
  TextRow,
  VulnDetail,
} from "../api/types";
import { AffectedTable, type Mine, place } from "../components/AffectedTable";
import { Cell } from "../components/Cell";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { epssText, epssUrgent } from "../components/FindingsTable";
import { FixFacts } from "../components/FixFacts";
import {
  findingAction,
  LevelBadge,
  levelLabel,
} from "../components/LevelBadge";
import { isNotFound, NotFound } from "../components/NotFound";
import { formatDate, span, useNow } from "../components/RelTime";
import { triggerText } from "../components/SignalChips";
import { Timeline } from "../components/Timeline";
import {
  noFixWords,
  type Upgrade,
  UpgradeCell,
  isWaiting,
  nofixReason,
  upgradeFor,
} from "../components/Upgrade";
import { lowestVersion } from "../components/versions";
import { useApi } from "../data";
import { Link, usePageTitle } from "../router";
import { rowClick } from "./Overview";

// verdictText says the level and why in words: "Patch now: exploited in the
// wild, critical severity".
export function verdictText(
  level: Action | "clear",
  triggers: string[],
  open: number,
): string {
  if (level === "clear" || open === 0) return "Nothing running is affected";
  return `${levelLabel[level]}: ${triggerText(triggers) || "no urgent signal"}`;
}

const isOpen = (f: FindingRow) => f.resolvedAt === null;

// Fix is the upgrade the page names. version is set only when every finding
// counted agrees on it; perVersion counts the different upgrades when they do
// not (each running version then needs its own).
export interface Fix {
  version: string;
  perVersion: number;
}

// fixFor reads the fix of the open findings when there are, else of all.
export function fixFor(findings: FindingRow[]): Fix {
  const open = findings.filter(isOpen);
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
  const open = findings.filter(isOpen);
  const rows = (open.length > 0 ? open : findings).filter(
    (f) => f.fixedIn === fix.version,
  );
  const known = Math.max(0, ...rows.map((f) => f.fixKnown ?? 0));
  const cleans = [...new Set(rows.map((f) => f.cleanIn))];
  const releases = [...new Set(rows.map((f) => f.fixRelease ?? ""))];
  // Versions on different lines each have a release of their own.
  if (releases.length > 1) return { target: "", note: "" };
  return upgradeFor(
    fix.version,
    cleans.length === 1 ? cleans[0] : "",
    known,
    releases[0],
  );
}

// waitingFix is a finding behind the fix agreed on when that fix is no
// upgrade target: every finding it covers has no stable release to patch to
// (a prerelease, an older line, no image yet, upstream's build, none known).
// Its nofixReason is the one they share, unknown when they differ; upstream
// names the programs of all. Null when there is a stable fix to name, or no
// single fix.
export function waitingFix(
  findings: FindingRow[],
  fix: Fix,
): FindingRow | null {
  if (!fix.version) return null;
  const open = findings.filter(isOpen);
  const rows = (open.length > 0 ? open : findings).filter(
    (f) => f.fixedIn === fix.version,
  );
  if (rows.length === 0 || !rows.every(isWaiting)) return null;
  const reasons = new Set(rows.map((f) => nofixReason(f) ?? "unknown"));
  const programs = rows.flatMap((f) => f.upstream?.split(", ") ?? []);
  return {
    ...rows[0],
    nofixReason: reasons.size === 1 ? nofixReason(rows[0]) : "unknown",
    upstream: uniq(programs).join(", ") || undefined,
  };
}

type Reason = { hit: boolean; what: string; more: string };

// reasons are the signals behind the level, the ones that speak for urgency
// first.
export function reasons(v: Pick<VulnDetail, "signals">): Reason[] {
  const s = v.signals;
  const score = s.cvss === null ? "" : `, ${s.cvss.toFixed(1)}`;
  const word = s.severity.charAt(0).toUpperCase() + s.severity.slice(1);
  const high = (x: string) => x === "critical" || x === "high";
  let kevMore = "Not in the CISA KEV catalogue";
  if (s.kev) {
    kevMore = "In the CISA KEV catalogue";
    if (s.kevAdded) kevMore += ` since ${formatDate(s.kevAdded)}`;
  }
  let severityMore = s.cvss === null ? "No CVSS score" : "CVSS base score";
  if (s.redhat !== "none" && s.redhat !== s.severity)
    severityMore = `Red Hat rates it ${s.redhat}`;
  const all: Reason[] = [
    {
      hit: s.kev,
      what: s.kev ? "Exploited in the wild" : "Not known to be exploited",
      more: kevMore,
    },
    {
      hit: s.exploit,
      what: s.exploit ? "Exploit is public" : "No public exploit known",
      more: "Exploit code or proof of concept",
    },
    {
      hit: high(s.severity) || high(s.redhat),
      what:
        s.severity === "none" ? "Severity unknown" : `${word} severity${score}`,
      more: severityMore,
    },
    {
      hit: s.epss !== null && s.epss >= epssUrgent,
      what:
        s.epss === null
          ? "No exploitation forecast yet"
          : `${epssText(s.epss)} chance of exploitation within 30 days`,
      more: "EPSS, urgent from 50 %",
    },
  ];
  return [...all.filter((r) => r.hit), ...all.filter((r) => !r.hit)];
}

function Why({ v }: { v: VulnDetail }) {
  const urgent = v.level === "now" || v.level === "nofix";
  return (
    <section>
      <h2 className="h2">
        {urgent ? "Why it is urgent" : "How serious it is"}
      </h2>
      <ul className="why plainlist">
        {reasons(v).map((r) => (
          <li key={r.what} className={r.hit ? "why-hit" : undefined}>
            <div className="why-what">{r.what}</div>
            <div className="why-more">{r.more}</div>
          </li>
        ))}
      </ul>
    </section>
  );
}

const maxTracks = 3;

function uniqBy<T>(xs: T[], key: (x: T) => string): T[] {
  const seen = new Set<string>();
  return xs.filter((x) => {
    const k = key(x);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

// partOf is what a finding's fixed version belongs to: the product, or the
// library in it, whose versions are its own.
function partOf(f: FindingRow): string {
  return f.component === f.productId || f.version === f.running
    ? f.productName
    : f.component;
}

// verdictTitle says what to do in one line.
export function verdictTitle(v: VulnDetail): string {
  const open = v.findings.filter(isOpen);
  if (open.length === 0) return verdictText("clear", [], 0);
  const fix = fixFor(v.findings);
  const waiting = waitingFix(v.findings, fix);
  if (v.level === "nofix" && waiting) {
    const w = noFixWords(
      waiting.nofixReason,
      fix.version,
      waiting.nofixRelease,
      waiting.upstream,
    );
    return `${levelLabel.nofix}: ${w.sub}`;
  }
  if (v.level === "now" || v.level === "soon") {
    if (open.every((f) => f.deploy))
      return `${levelLabel[v.level]}: deploy ${uniq(open.map((f) => `${f.productName} ${f.deploy}`)).join(", ")}`;
    const parts = [...new Set(open.map(partOf))];
    if (fix.version && !waiting && parts.length === 1) {
      const { target } = upgradeOf(v.findings, fix);
      if (target)
        return `${levelLabel[v.level]}: upgrade ${parts[0]} to ${target}`;
    }
  }
  return verdictText(v.level, v.triggers, open.length);
}

function Verdict({ v }: { v: VulnDetail }) {
  const now = useNow();
  const open = v.findings.filter(isOpen);
  if (open.length === 0) {
    return (
      <section className="slate slate-clear">
        <h2 className="verdict text-safe">{verdictTitle(v)}</h2>
      </section>
    );
  }
  const fix = fixFor(v.findings);
  const up = upgradeOf(v.findings, fix);
  const waiting = waitingFix(v.findings, fix);
  const oldest = open.reduce((a, b) =>
    Date.parse(b.firstSeen) < Date.parse(a.firstSeen) ? b : a,
  );
  // Findings that differ only in the product version share their facts.
  const trackKey = (f: FindingRow) =>
    [f.productId, f.component, f.version, f.fixedIn].join("\n");
  const tracks = uniqBy(open, trackKey);
  const runningOf = (t: FindingRow) =>
    uniq(open.filter((f) => trackKey(f) === trackKey(t)).map((f) => f.running));
  return (
    <section className={`slate slate-${v.level}`}>
      <h2 className="verdict">{verdictTitle(v)}</h2>
      <p className="verdict-sub">
        You run{" "}
        {uniqBy(open, (f) => `${f.productId}\n${f.running}`).map((f, i) => (
          <Fragment key={f.id}>
            {i > 0 && ", "}
            <Link
              className="pname"
              to={`/p/${encodeURIComponent(f.productId)}`}
            >
              {f.productName}
            </Link>{" "}
            <span className="ver">{f.running}</span>
          </Fragment>
        ))}
        , open for {span(oldest.firstSeen, now)}.
        {fix.perVersion > 0 &&
          !open.every(isWaiting) &&
          " The versions need different upgrades."}
      </p>
      {up.note && !waiting && (
        <p className="verdict-sub warn-t">
          {up.target === fix.version ? `${fix.version} ${up.note}` : up.note}
        </p>
      )}
      {tracks.slice(0, maxTracks).map((f) => (
        <FixFacts
          key={f.id}
          f={f}
          named={tracks.length > 1}
          running={runningOf(f)}
        />
      ))}
    </section>
  );
}

// Prose is a generated text, always with who wrote it.
function Prose({ row, lead }: { row: TextRow; lead?: boolean }) {
  return (
    <div className={lead ? "vlead" : "panel pad"}>
      <p className="prose">{row.text}</p>
      <span className="l2 mt-3">
        Written by {row.model} from the sources below, {formatDate(row.at)}.
      </span>
    </div>
  );
}

// AffectsYou lists the findings: the open ones, and under a row that opens
// them the resolved ones, which are history. The action is a column only
// where open rows can differ in it.
function AffectsYou({ findings }: { findings: FindingRow[] }) {
  const [more, setMore] = useState(false);
  const open = findings.filter(isOpen);
  const done = findings.filter((f) => !isOpen(f));
  const folded = open.length > 0 && done.length > 0;
  const action = open.length > 1;
  return (
    <table className="t t-cards">
      <thead>
        <tr>
          {action && <th>Action</th>}
          <th>Product</th>
          <th>Component</th>
          <th>Running</th>
          <th>Verdict</th>
          <th>Upgrade to</th>
        </tr>
      </thead>
      <tbody>
        {open.map(row)}
        {folded && (
          <tr className="more-rows">
            <td colSpan={action ? 6 : 5}>
              <button
                type="button"
                aria-expanded={more}
                onClick={() => setMore(!more)}
              >
                {done.length} resolved earlier
              </button>
            </td>
          </tr>
        )}
        {(more || !folded) && done.map(row)}
      </tbody>
    </table>
  );

  function row(f: FindingRow) {
    const to = `/p/${encodeURIComponent(f.productId)}`;
    return (
      <tr
        key={f.id}
        className={`go${f.resolvedAt || f.muted ? " quiet" : ""}`}
        onClick={rowClick(to)}
      >
        {action &&
          (isOpen(f) ? (
            <Cell label="Action">
              <LevelBadge level={findingAction(f)} />
            </Cell>
          ) : (
            <td />
          ))}
        <Cell className="cell-head">
          <Link className="pname" to={to}>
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
        <Cell label="Upgrade to" className="ver">
          <UpgradeCell f={f} />
        </Cell>
      </tr>
    );
  }
}

function uniq(xs: string[]): string[] {
  return xs.filter((x, i) => x !== "" && xs.indexOf(x) === i);
}

type Pkg = RecordRow["affected"][number];

// byPackage merges the entries of one package: OSV lists a package once per
// range, and its ranges belong together.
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

// named says whether a finding belongs to a package by name: the package it
// names in that ecosystem (openssh of Debian:13 for the component
// deb:openssh), or the component's name in the package name (tomcat in
// org.apache.tomcat.embed:tomcat-embed-core).
function named(f: FindingRow, a: Pkg): boolean {
  if (f.package !== "" && f.package === a.package) {
    return !f.ecosystem || !a.ecosystem || f.ecosystem === a.ecosystem;
  }
  return a.package.toLowerCase().includes(f.component.toLowerCase());
}

// runningFor is, per package, the versions in use that a finding ties to it:
// by name, else, for a finding no package carries the name of (temurin-25 for
// java), by its version falling into the package's ranges.
export function runningFor(pkgs: Pkg[], findings: FindingRow[]): Mine[][] {
  const open = findings.filter(isOpen);
  const mine = (f: FindingRow): Mine => ({
    version: f.version,
    fixedIn: f.fixedIn,
  });
  const stray = open.filter((f) => !pkgs.some((a) => named(f, a)));
  return pkgs.map((a) =>
    uniqBy(
      [
        ...open.filter((f) => named(f, a)),
        ...stray.filter((f) => place(a.ranges, mine(f)).hits.length > 0),
      ].map(mine),
      (m) => `${m.version}\n${m.fixedIn}`,
    ),
  );
}

function Affected({ v }: { v: VulnDetail }) {
  const recs = v.records.filter((r) => r.affected.length > 0);
  if (recs.length === 0) {
    return (
      <div className="panel pad">
        <Empty>No source lists affected versions.</Empty>
      </div>
    );
  }
  return recs.map((rec) => {
    const pkgs = byPackage(rec.affected);
    return (
      <div key={`${rec.source}-${rec.sourceId}`} className="range-rec">
        <div className="range-src">
          {rec.source}
          <span className="code">{rec.sourceId}</span>
          {rec.withdrawn && <span>withdrawn</span>}
        </div>
        <div className="panel">
          <AffectedTable pkgs={pkgs} running={runningFor(pkgs, v.findings)} />
        </div>
      </div>
    );
  });
}

// safeUrl is url when it is a web address; anything else is not linked.
function safeUrl(url: string): string | undefined {
  return /^https?:\/\//i.test(url) ? url : undefined;
}

function Sources({ records }: { records: RecordRow[] }) {
  if (records.length === 0) return <Empty>No source record yet.</Empty>;
  return (
    <ul className="srcs panel rows plainlist">
      {records.map((r) => {
        const url = safeUrl(r.url);
        const says = [
          r.withdrawn ? "withdrawn" : "",
          r.severity === "none" ? "" : r.severity,
          r.cvss === null ? "" : r.cvss.toFixed(1),
          r.published ? `published ${formatDate(r.published)}` : "",
          r.modified ? `modified ${formatDate(r.modified)}` : "",
        ].filter(Boolean);
        return (
          <li key={`${r.source}-${r.sourceId}`}>
            <span>
              {r.source}{" "}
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
            </span>
            <span>{says.join(", ")}</span>
          </li>
        );
      })}
    </ul>
  );
}

// otherIds are the names the page's own id does not already say: an alias
// that only wraps it (DEBIAN-CVE-… around CVE-…) is the same name again.
export function otherIds(v: Pick<VulnDetail, "id" | "aliases" | "cwes">) {
  return [...v.aliases.filter((a) => !a.includes(v.id)), ...v.cwes];
}

// Head is the one line that names the page: where it hangs, its id once, and
// the way to the advisory.
function Head({ id, v }: { id: string; v?: VulnDetail }) {
  const ids = v ? otherIds(v) : [];
  const advisory = v?.records.find((r) => !r.withdrawn && safeUrl(r.url));
  return (
    <div className="vhead">
      <div className="crumb">
        <Link to="/">Overview</Link> /
      </div>
      <h1 className="code">{v?.id ?? id}</h1>
      {ids.length > 0 && (
        <span className="vhead-ids code">{ids.join(", ")}</span>
      )}
      {advisory && (
        <a
          className="btn btn-pri"
          href={safeUrl(advisory.url)}
          target="_blank"
          rel="noreferrer noopener"
        >
          Open advisory
        </a>
      )}
    </div>
  );
}

// titleMax is the longest summary that still reads as a title.
const titleMax = 140;

// isTitle reports whether a summary is a title: one line of at most titleMax
// characters.
export function isTitle(summary: string): boolean {
  return (
    summary !== "" && summary.length <= titleMax && !/[\r\n]/.test(summary)
  );
}

function Body({ v }: { v: VulnDetail }) {
  const summary = v.summary.trim();
  const details = v.details.trim();
  // The title says what it is in one line: the advisory's own summary when it
  // is one (NVD's is its whole description), else the generated title. A long
  // summary leads as text when no generated text does, and otherwise stands
  // with the advisory text below.
  const titled = isTitle(summary);
  const title = titled ? summary : v.title.trim();
  const long = titled ? "" : summary;
  const source = [v.plain ? long : "", details === summary ? "" : details]
    .filter(Boolean)
    .join("\n\n");
  // The verdict says a single, plain, open finding in full; the table is for
  // everything else.
  const table =
    v.findings.length > 1 ||
    v.findings.some((f) => !isOpen(f) || f.muted || f.verdict !== "affected");
  return (
    <>
      {title && <p className="vtitle">{title}</p>}
      {v.plain ? (
        <Prose row={v.plain} lead />
      ) : (
        long && (
          <div className="vlead">
            <p className="prose">{long}</p>
          </div>
        )
      )}
      <Verdict v={v} />
      {table && (
        <>
          <h2 className="h2">What you run</h2>
          <div className="panel">
            <AffectsYou findings={v.findings} />
          </div>
        </>
      )}
      <Why v={v} />
      <section>
        <h2 className="h2">
          Affected versions <small>as the sources state them</small>
        </h2>
        <Affected v={v} />
      </section>
      <div className="cols">
        <div className="min-w-0">
          <section>
            <h2 className="h2">Sources</h2>
            <Sources records={v.records} />
          </section>
        </div>
        <div className="min-w-0">
          {v.needs && (
            <section>
              <h2 className="h2">What an attacker needs</h2>
              <Prose row={v.needs} />
            </section>
          )}
          <section>
            <h2 className="h2">What happened</h2>
            <Timeline rows={v.timeline} />
          </section>
        </div>
      </div>
      {source && (
        <>
          <h2 className="h2">
            Advisory text <small>as the source wrote it</small>
          </h2>
          <div className="panel pad details">{source}</div>
        </>
      )}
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
      <Head id={id} v={data ?? undefined} />
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? (
        <Body v={data} />
      ) : (
        !error && <span className="skeleton skeleton-block" />
      )}
    </>
  );
}

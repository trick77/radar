// The software page: what to install, for which product, and how long each has
// been exposed. Radar finds vulnerabilities, but the work is upgrades, so the
// page counts those.
import { Fragment, type MouseEvent, type ReactNode, useState } from "react";

import type {
  Action,
  ActivityRow,
  ExposureRow,
  NewestFinding,
  Overview as OverviewData,
  ProductRow,
  RunningRow,
  RunningUpgrade,
  ScanIssue,
  ScanState,
  SourceRow,
} from "../api/types";
import { Dot } from "../components/Dot";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { AxisLabels, ExposureBars, ExposureKey } from "../components/Exposure";
import {
  actions,
  type BadgeLevel,
  levelLabel,
  updateOnly,
} from "../components/LevelBadge";
import { ProductIcon } from "../components/ProductIcon";
import { RelTime, span, useNow } from "../components/RelTime";
import { ReplaceRunning } from "../components/SetRunning";
import { StatTile } from "../components/StatTile";
import { supportWarning } from "../components/Support";
import { knownText, noFixWords } from "../components/Upgrade";
import type { ApiState } from "../data";
import { isPlainClick, Link, navigate, usePageTitle } from "../router";

// rowClick follows a row's own target unless the click hit a link inside it.
export function rowClick(to: string) {
  return (e: MouseEvent<HTMLElement>) => {
    if (!isPlainClick(e)) return;
    const target = e.target as Element;
    if (target.closest("a, button, input, select, label")) return;
    navigate(to);
  };
}

// clip shortens a summary to about max characters, at a word.
export function clip(text: string, max = 110): string {
  const t = text.trimEnd();
  if (t.length <= max) return t;
  const cut = t.slice(0, max);
  const space = cut.lastIndexOf(" ");
  return `${(space > max * 0.6 ? cut.slice(0, space) : cut).replace(/[\s,.;:]+$/, "")}…`;
}

// scanIncomplete reports an own image whose contents are not all read: zero
// open findings then means none found so far, not none.
export function scanIncomplete(p: Pick<ProductRow, "scan">): boolean {
  return p.scan !== null && !p.scan.complete;
}

// beingChecked reports a product with a running version not judged yet:
// nothing open then means nothing looked at, as before the first scan.
export function beingChecked(p: Pick<ProductRow, "running">): boolean {
  return p.running.some((r) => r.pending);
}

// findingsStale reports a product whose open findings can only be those of a
// version no longer running: none of its running versions is judged yet.
export function findingsStale(p: Pick<ProductRow, "running">): boolean {
  return p.running.every((r) => r.pending);
}

function issueText(i: ScanIssue): string {
  if (i.status === "pending") {
    return i.part === "npm" ? "npm scan pending" : "Scan pending";
  }
  const what = i.part === "npm" ? "npm unknown" : "Contents unknown";
  return i.reason ? `${what}: ${i.reason}` : what;
}

// scanNotes is a line per part, status and reason not read; when the issues
// are about more than one version, each line names its versions.
export function scanNotes(scan: ScanState | null): string[] {
  if (!scan || scan.complete) return [];
  const groups = new Map<string, { text: string; versions: string[] }>();
  for (const i of scan.issues) {
    const key = `${i.part}\n${i.status}\n${i.reason}`;
    const g = groups.get(key) ?? { text: issueText(i), versions: [] };
    if (i.version && !g.versions.includes(i.version))
      g.versions.push(i.version);
    groups.set(key, g);
  }
  const versions = new Set(scan.issues.map((i) => i.version));
  return [...groups.values()].map((g) =>
    versions.size > 1 && g.versions.length > 0
      ? `${g.text} (${g.versions.join(", ")})`
      : g.text,
  );
}

const productUrl = (id: string) => `/p/${encodeURIComponent(id)}`;

const numbers = [
  "No",
  "One",
  "Two",
  "Three",
  "Four",
  "Five",
  "Six",
  "Seven",
  "Eight",
  "Nine",
  "Ten",
  "Eleven",
  "Twelve",
];
const inWords = (n: number) => numbers[n] ?? String(n);

// shieldTitle is what is left to do when no release fixes what is exploited.
// In a package bundled in an own image that is a check: Radar does not know
// whether the image uses it.
export function shieldTitle(p: ProductRow, f: NewestFinding): string {
  return f.component
    ? `Check whether ${p.name} uses ${f.component}`
    : `Take ${p.name} offline or shield it`;
}

// closesText is what an upgrade does for the open findings of its version.
export function closesText(u: RunningUpgrade): string {
  if (u.closes === 0) return `Closes none of ${u.open} for certain`;
  if (u.closes < u.open) return `Closes ${u.closes} of ${u.open} findings`;
  if (u.open === 1) return "Closes the finding";
  return u.open === 2
    ? "Closes both findings"
    : `Closes all ${u.open} findings`;
}

// headline says in one sentence what there is to do, and in a second what
// that brings.
export function headline(
  o: OverviewData,
  now: number,
): { title: string; sub: string } {
  const total = actions.reduce((n, lv) => n + o.counts[lv], 0);
  const open = Object.values(o.exposure)
    .flat()
    .filter((r) => r.to === null)
    .map((r) => r.from)
    .sort((a, b) => Date.parse(a) - Date.parse(b));
  const longest =
    open.length === 0
      ? ""
      : open.length === 1
        ? ` It has been open for ${span(open[0], now)}.`
        : ` The longest has been open for ${span(open[0], now)}.`;
  const openText = `${total} ${total === 1 ? "finding is" : "findings are"} open.${longest}`;

  // Two running versions of a product are two upgrades.
  const upgrades = o.products
    .flatMap((p) => p.running.map((r) => r.upgrade))
    .filter((u) => u !== null);
  const level = (["now", "soon"] as const).find((lv) =>
    upgrades.some((u) => u.level === lv),
  );
  const ups = upgrades.filter((u) => u.level === level);
  const n = ups.length;
  const title = `${inWords(n)} ${n === 1 ? "upgrade" : "upgrades"} to do ${level}`;
  // What is exploited and has no fix goes before any upgrade.
  const exposed = o.products.filter((p) => p.shield && !findingsStale(p));
  // Those hit themselves go first: of a bundled package Radar only asks for a
  // check.
  const hit = exposed.filter((p) => !p.shield?.component);
  const first = hit.length > 0 ? hit : exposed;
  if (first.length > 0) {
    const n = inWords(first.length).toLowerCase();
    const [p] = first;
    return {
      title:
        first.length === 1 && p.shield
          ? shieldTitle(p, p.shield)
          : hit.length > 0
            ? `Take ${n} products offline or shield them`
            : `Check ${n} images for exploited packages`,
      sub: level ? `${title}. ${openText}` : openText,
    };
  }
  if (level) {
    // What is most urgent goes first, also when nothing can be installed.
    const stuck = o.products.filter(
      (p) => p.level === "now" && !findingsStale(p),
    );
    if (level === "soon" && stuck.length > 0) {
      const who =
        stuck.length === 1 ? stuck[0].name : `${stuck.length} products`;
      return {
        title: `No upgrade known for ${who}`,
        sub: `${title}. ${openText}`,
      };
    }
    const closes = ups.reduce((sum, u) => sum + u.closes, 0);
    // A library's fix is no product release: how many findings the upgrade
    // that brings it closes is not known, so no number is claimed.
    if (closes === 0 || ups.some((u) => u.version === "" || u.componentsFirst))
      return { title, sub: openText };
    const of =
      closes < total
        ? `${closes} of ${total} open findings`
        : total === 1
          ? "the one open finding"
          : `all ${total} open findings`;
    const who = n === 1 ? "It closes" : "Together they close";
    return { title, sub: `${who} ${of}.${longest}` };
  }
  // Something urgent without an upgrade: no fix is out. Or the version was just
  // replaced: the open findings are the old one's until the new one is judged.
  const urgent = o.products.filter((p) =>
    ["now", "soon", "nofix"].includes(p.level),
  );
  if (urgent.length > 0)
    return {
      title: urgent.every(findingsStale)
        ? "Being checked"
        : "Nothing to install yet",
      sub: openText,
    };
  if (o.products.length === 0)
    return {
      title: "Nothing on the watchlist",
      sub: "Products come from conf/watchlist.yaml, read at start.",
    };
  if (total > 0) return { title: "Nothing urgent", sub: openText };
  if (o.products.some((p) => !p.baselined))
    return {
      title: "First scan running",
      sub: "Findings show up here as they are found.",
    };
  if (o.products.some(beingChecked))
    return {
      title: "Being checked",
      sub: "A running version is new to Radar, its findings show up here as they are found.",
    };
  if (o.products.some(scanIncomplete))
    return {
      title: "Nothing found so far",
      sub: "Not every image could be read, see below.",
    };
  return {
    title: "Nothing to patch",
    sub: `Radar is watching ${o.products.length} ${o.products.length === 1 ? "product" : "products"}.`,
  };
}

const groupHint: Record<Action, string> = {
  now: "Exploited, exploit public, critical or likely to be exploited, and a fix is out",
  soon: "High severity, a fix is out",
  nofix: "Urgent, but no stable release fixes it",
  watch: "Below high severity, no exploit signal",
};

const triggerWords: Record<string, string> = {
  compromised: "release compromised",
  kev: "exploited",
  exploit: "exploit public",
  critical: "critical",
  epss: "likely to be exploited",
  high: "high",
};

function Versions({ rows }: { rows: RunningRow[] }) {
  return rows.map((r, i) => (
    <Fragment key={r.version}>
      {i > 0 && ", "}
      <span className="ver">{r.version}</span>
    </Fragment>
  ));
}

// names lists the first few of many.
export function names(xs: string[], max = 3): string {
  const more = xs.length - max;
  return more > 0
    ? `${xs.slice(0, max).join(", ")} and ${more} more`
    : xs.join(", ");
}

// maxSegments is how many findings a row of segments still shows one by one.
const maxSegments = 24;

// Meter shows how many of the open findings an upgrade closes; the words
// below say the same.
function Meter({ u }: { u: RunningUpgrade }) {
  const n = Math.min(u.open, maxSegments);
  // Rounded down, so only an upgrade that closes all fills it; but one that
  // closes anything shows.
  const on = Math.max(
    Math.min(u.closes, 1),
    Math.floor((u.closes / Math.max(u.open, 1)) * n),
  );
  return (
    <div className="meter" aria-hidden="true">
      {Array.from({ length: n }, (_, i) => (
        <i key={i} className={i < on ? "on" : undefined} />
      ))}
    </div>
  );
}

// TargetNote warns of an upgrade target with known vulnerabilities of its own.
function TargetNote({ p, u }: { p: ProductRow; u: RunningUpgrade }) {
  const known = knownText(u.check, p.checkScope, p.name);
  if (!known?.warn) return null;
  return <span className="l2 warn-t">Has {known.text}</span>;
}

// UpgradeTodo is what to install for one running version.
function UpgradeTodo({
  p,
  r,
  u,
  reload,
}: {
  p: ProductRow;
  r: RunningRow;
  u: RunningUpgrade;
  reload: () => void;
}) {
  const from = p.running.length > 1 && (
    <span className="l2">
      From <span className="ver">{r.version}</span>
    </span>
  );
  const libs = u.components;
  if (u.version === "" || u.componentsFirst) {
    return (
      <div className="todo">
        <div className="todo-act">
          Update {libs.length === 1 ? libs[0] : `${libs.length} libraries`}
        </div>
        {from}
        {libs.length > 1 && <span className="l2">{names(libs)}</span>}
        {u.version && (
          <>
            <span className="l2">
              <span className="ver">{u.version}</span>{" "}
              {closesText(u).replace(/^C/, "c")}
            </span>
            <TargetNote p={p} u={u} />
          </>
        )}
      </div>
    );
  }
  return (
    <div className="todo">
      <div className="todo-act">
        {p.origin === "image" ? "Deploy" : "Upgrade to"}{" "}
        <span className="ver">{u.version}</span>
      </div>
      {from}
      <Meter u={u} />
      <span className="l2">{closesText(u)}</span>
      {libs.length > 0 && (
        <span className="l2">Fixes are also out for {names(libs)}</span>
      )}
      <TargetNote p={p} u={u} />
      <ReplaceRunning
        product={p}
        running={r}
        to={u.version}
        label="Done"
        onDone={reload}
      />
    </div>
  );
}

function Todo({
  p,
  level,
  reload,
}: {
  p: ProductRow;
  level: Action;
  reload: () => void;
}) {
  const n = p.newest;
  const ups = p.running.flatMap((r) =>
    r.upgrade ? [{ r, u: r.upgrade }] : [],
  );
  const lessUrgent = ups
    .filter(({ u }) => u.level !== level)
    .map(({ r, u }) => (
      <span key={r.version} className="l2">
        Less urgent: <span className="ver">{r.version}</span>
        {u.version ? (
          <>
            {" "}
            to <span className="ver">{u.version}</span>
          </>
        ) : (
          `, update ${names(u.components)}`
        )}
      </span>
    ));
  if (level === "nofix") {
    const w = noFixWords(
      n?.nofixReason,
      n?.fixedIn ?? "",
      n?.nofixRelease,
      n?.upstream,
    );
    return (
      <div className="todo">
        <div className="todo-act todo-quiet capitalize-first">{w.text}</div>
        <span className="l2">{w.sub}</span>
        {lessUrgent}
      </div>
    );
  }
  if (level === "watch") {
    return (
      <div className="todo">
        <div className="todo-act todo-quiet">Nothing urgent</div>
        {ups
          .filter(({ u }) => u.version !== "")
          .map(({ r, u }) => (
            <span key={r.version} className="l2">
              <span className="ver">{u.version}</span>{" "}
              {closesText(u).replace(/^C/, "c")}
            </span>
          ))}
      </div>
    );
  }
  const due = ups.filter(({ u }) => u.level === level);
  return (
    <>
      {due.length === 0 && (
        <div className="todo">
          <div className="todo-act todo-quiet">
            {findingsStale(p) ? "No upgrade known yet" : "No upgrade known"}
          </div>
          <span className="l2">
            {findingsStale(p)
              ? "The running version is being checked"
              : n?.fixedIn
                ? `The advisory names ${n.fixedIn}`
                : "No release with the fix known"}
          </span>
        </div>
      )}
      {due.map(({ r, u }) => (
        <UpgradeTodo key={r.version} p={p} r={r} u={u} reload={reload} />
      ))}
      {lessUrgent}
    </>
  );
}

function Lane({
  p,
  level,
  rows,
  now,
  reload,
}: {
  p: ProductRow;
  level: Action;
  rows: ExposureRow[];
  now: number;
  reload: () => void;
}) {
  const n = p.newest;
  const since =
    rows.find((r) => r.to === null && r.vulnId === n?.vulnId)?.from ??
    n?.firstSeen;
  const why = n ? triggerWords[n.triggers[0]] : undefined;
  const note = scanNotes(p.scan)[0];
  return (
    <section className={`lane lane-${level}`} aria-label={p.name}>
      <div className="min-w-0">
        <div className="prod">
          <ProductIcon product={p} />
          <div className="min-w-0">
            <h3>
              <Link to={productUrl(p.id)}>{p.name}</Link>
            </h3>
            {p.running.length > 0 && (
              <span className="l2">
                Running <Versions rows={p.running} />
              </span>
            )}
            {p.note && <span className="l2">{p.note}</span>}
            {!p.baselined && <span className="l2">First scan running</span>}
            {p.baselined && beingChecked(p) && (
              <span className="l2">Being checked</span>
            )}
            {scanIncomplete(p) && (
              <span className="l2 warn-t">Scan incomplete: {note}</span>
            )}
          </div>
        </div>
      </div>
      <div className="min-w-0">
        <ExposureBars rows={rows} name={p.name} now={now} />
        {n && (
          <div className="lane-why">
            {why && <span className={`do do-${level}`}>{why}</span>}
            <Link
              to={`/v/${encodeURIComponent(n.vulnId)}`}
              title={n.summary && `${n.vulnId}: ${n.summary}`}
            >
              {clip(n.summary || n.vulnId, 80)}
            </Link>
            {since && <span>open {span(since, now)}</span>}
          </div>
        )}
      </div>
      <div className="min-w-0">
        <Todo p={p} level={level} reload={reload} />
        {p.running.map((r) => {
          const s = supportWarning(r);
          return (
            s && (
              <span key={r.version} className="l2 warn-t">
                {s}
              </span>
            )
          );
        })}
      </div>
    </section>
  );
}

function Lanes({
  data,
  now,
  reload,
}: {
  data: OverviewData;
  now: number;
  reload: () => void;
}) {
  const groups = actions
    .map((lv) => ({ lv, of: data.products.filter((p) => p.level === lv) }))
    .filter((g) => g.of.length > 0);
  return groups.map(({ lv, of }, i) => (
    <Fragment key={lv}>
      <div className="sec">
        <h2 className="h2">
          <Link to={`/findings?level=${lv}`}>{levelLabel[lv]}</Link>
        </h2>
        <p>{groupHint[lv]}</p>
        {i === 0 && <ExposureKey />}
      </div>
      <div className="panel">
        <div className="lane-head" aria-hidden="true">
          <span>Product</span>
          <AxisLabels now={now} />
          <span>What to do</span>
        </div>
        {of.map((p) => (
          <Lane
            key={p.id}
            p={p}
            level={lv}
            rows={data.exposure[p.id] ?? []}
            now={now}
            reload={reload}
          />
        ))}
      </div>
    </Fragment>
  ));
}

// Tiles count the open findings per action, a segment each in the line below.
function Tiles({ data }: { data: OverviewData }) {
  return (
    <div className="figs figs-lanes">
      {actions.map((lv) => {
        const n = data.counts[lv];
        const within = data.products.filter((p) => p.counts[lv] > 0).length;
        return (
          <StatTile
            key={lv}
            label={levelLabel[lv]}
            to={`/findings?level=${lv}`}
            value={String(n)}
            unit={
              within > 0
                ? `in ${within} ${within === 1 ? "product" : "products"}`
                : undefined
            }
            tone={n > 0 && (lv === "now" || lv === "soon") ? lv : undefined}
          >
            <div className="segs" aria-hidden="true">
              {n === 0 && <i />}
              {Array.from({ length: Math.min(n, maxSegments) }, (_, i) => (
                <i key={i} className={`seg-${lv}`} />
              ))}
            </div>
          </StatTile>
        );
      })}
    </div>
  );
}

// quietNote is what is still worth knowing about a product with nothing open,
// null when that is nothing.
function quietNote(
  p: ProductRow,
  reload: () => void,
): { text: ReactNode; warn: boolean } | null {
  const parts: { text: ReactNode; warn?: boolean }[] = [];
  if (scanIncomplete(p))
    parts.push({
      text: `scan incomplete: ${scanNotes(p.scan)[0]}`,
      warn: true,
    });
  if (updateOnly(p) && !beingChecked(p))
    parts.push({
      text: (
        <>
          <span className="ver">{p.latest}</span> is out
          {/* With several versions it is not clear which one was replaced. */}
          {p.running.length === 1 && p.running[0].manual && (
            <>
              {" "}
              <ReplaceRunning
                product={p}
                running={p.running[0]}
                to={p.latest}
                label="Done"
                onDone={reload}
              />
            </>
          )}
        </>
      ),
    });
  for (const r of p.running) {
    const s = supportWarning(r);
    if (s) parts.push({ text: s, warn: true });
  }
  if (parts.length === 0) return null;
  return {
    warn: parts.some((x) => x.warn),
    text: parts.map((x, i) => (
      <Fragment key={i}>
        {i > 0 && ", "}
        {x.warn ? <span className="warn-t">{x.text}</span> : x.text}
      </Fragment>
    )),
  };
}

const quietMax = 8;

// Quiet lists the products without an open finding, those with something
// worth knowing first.
function Quiet({
  title,
  products,
  reload,
}: {
  title: string;
  products: ProductRow[];
  reload: () => void;
}) {
  const [all, setAll] = useState(false);
  const quiet = products
    .filter((p) => p.level === "clear")
    .map((p) => ({ p, note: quietNote(p, reload) }))
    .sort(
      (a, b) =>
        Number(b.note?.warn ?? false) - Number(a.note?.warn ?? false) ||
        Number(b.note !== null) - Number(a.note !== null) ||
        a.p.name.localeCompare(b.p.name, undefined, { sensitivity: "base" }),
    );
  if (quiet.length === 0) return null;
  return (
    <section>
      <h2 className="h2">{title}</h2>
      <ul className="panel rows facts plainlist">
        {quiet.slice(0, all ? undefined : quietMax).map(({ p, note }) => (
          <li key={p.id}>
            <Dot
              tone={
                note?.warn
                  ? "warn"
                  : p.baselined && !beingChecked(p) && !note
                    ? "ok"
                    : undefined
              }
            />
            <span>
              <Link to={productUrl(p.id)}>{p.name}</Link>{" "}
              <span className="text-muted">
                <Versions rows={p.running} />
              </span>
            </span>
            <span className="text-muted">{note?.text}</span>
          </li>
        ))}
      </ul>
      {!all && (
        <More n={quiet.length - quietMax} onClick={() => setAll(true)} />
      )}
    </section>
  );
}

// More offers the n rows a list left out, nothing when there are none.
function More({ n, onClick }: { n: number; onClick: () => void }) {
  if (n <= 0) return null;
  return (
    <button type="button" className="textbtn mt-2" onClick={onClick}>
      Show {n} more
    </button>
  );
}

function LastOk({ s }: { s: SourceRow }) {
  return s.lastOk ? (
    <>
      last answer <RelTime at={s.lastOk} />
    </>
  ) : (
    "never answered"
  );
}

// Sources lists where the advisories come from, the failing ones first.
function Sources({ sources }: { sources: SourceRow[] }) {
  const bad = sources.filter((s) => !s.healthy);
  const ok = sources.filter((s) => s.healthy);
  return (
    <section>
      <div className="sec">
        <h2 className="h2">Sources</h2>
        {sources.length > 0 && (
          <p>
            {ok.length} of {sources.length} working
          </p>
        )}
      </div>
      {sources.length === 0 ? (
        <Empty>No source polled yet.</Empty>
      ) : (
        <ul className="panel rows facts plainlist">
          {[...bad, ...ok].map((s) => (
            <li key={s.source}>
              <Dot tone={s.healthy ? "ok" : "bad"} />
              <span>{s.source}</span>
              <span className={s.healthy ? "text-muted" : "warn-t"}>
                {!s.healthy && `failing${s.error && `: ${s.error}`}, `}
                <LastOk s={s} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

// kinds are the words for what happened, on the colour of what they ask for.
const kinds: Record<string, { word: string; tone?: BadgeLevel }> = {
  "finding-new": { word: "New" },
  "finding-resolved": { word: "Closed", tone: "clear" },
  kev: { word: "Exploited", tone: "now" },
  exploit: { word: "Exploit public", tone: "now" },
  "level-up": { word: "More urgent", tone: "soon" },
  "level-down": { word: "Less urgent" },
  "source-error": { word: "Source", tone: "soon" },
  "fix-available": { word: "Fix out", tone: "clear" },
  release: { word: "Release" },
};

const latelyMax = 8;

function Lately({ data }: { data: OverviewData }) {
  const [all, setAll] = useState(false);
  const products = new Map(data.products.map((p) => [p.id, p]));
  const rows = data.activity
    .slice()
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  const item = (a: ActivityRow, i: number) => {
    const p = products.get(a.productId);
    const kind = kinds[a.kind];
    return (
      <li key={`${a.at}-${i}`}>
        <RelTime at={a.at} />
        <span>
          {kind && (
            <span className={kind.tone ? `do do-${kind.tone}` : "do"}>
              {kind.word}
            </span>
          )}
        </span>
        <span className="prod">
          {p ? (
            <>
              <ProductIcon product={p} size="sm" />
              <Link to={productUrl(p.id)}>{p.name}</Link>
            </>
          ) : (
            a.productId
          )}
        </span>
        <span>
          {a.vulnId ? (
            <Link to={`/v/${encodeURIComponent(a.vulnId)}`}>{a.text}</Link>
          ) : (
            a.text
          )}
        </span>
      </li>
    );
  };
  return (
    <section>
      <h2 className="h2">Lately</h2>
      {rows.length === 0 ? (
        <Empty>Nothing happened yet.</Empty>
      ) : (
        <ul className="panel rows act plainlist">
          {rows.slice(0, all ? undefined : latelyMax).map(item)}
        </ul>
      )}
      {!all && (
        <More n={rows.length - latelyMax} onClick={() => setAll(true)} />
      )}
    </section>
  );
}

function Loaded({ data, reload }: { data: OverviewData; reload: () => void }) {
  const now = useNow();
  const { title, sub } = headline(data, now);
  return (
    <>
      <h1 className="title">{title}</h1>
      <p className="lead">
        {/* The figures stand out; every second part is one. */}
        {sub
          .split(/(\d+(?: of \d+)?(?: (?:h|days?|months?|years?)\b)?)/)
          .map((part, i) => (i % 2 ? <b key={i}>{part}</b> : part))}
      </p>
      {data.products.length > 0 && <Tiles data={data} />}
      <Lanes data={data} now={now} reload={reload} />
      <div className="rest">
        <div className="min-w-0">
          <Lately data={data} />
          <Sources sources={data.sources} />
        </div>
        <div className="min-w-0">
          <Quiet
            title="Nothing open"
            products={data.products.filter(
              (p) => p.baselined && !beingChecked(p),
            )}
            reload={reload}
          />
          <Quiet
            title="Being checked"
            products={data.products.filter(
              (p) => p.baselined && beingChecked(p),
            )}
            reload={reload}
          />
          <Quiet
            title="Waiting for the first scan"
            products={data.products.filter((p) => !p.baselined)}
            reload={reload}
          />
        </div>
      </div>
    </>
  );
}

export function SoftwarePage({ state }: { state: ApiState<OverviewData> }) {
  usePageTitle("Software");
  const { data, error, reload } = state;
  return (
    <>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? (
        <Loaded data={data} reload={reload} />
      ) : (
        <>
          <h1 className={error ? "sr-only" : "title"}>
            <span className="sr-only">Software</span>
            {!error && (
              <span
                className="bone skeleton"
                style={{ width: 230 }}
                aria-hidden="true"
              />
            )}
          </h1>
          {!error &&
            [1, 2, 3].map((i) => (
              <span key={i} className="skeleton skeleton-block" />
            ))}
        </>
      )}
    </>
  );
}

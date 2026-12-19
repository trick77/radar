// The overview: what needs doing, per product, over time, and lately.
import { Fragment, type MouseEvent } from "react";

import type {
  Action,
  ActivityRow,
  Overview as OverviewData,
  ProductRow,
  RunningRow,
  ScanIssue,
  ScanState,
  SourceRow,
} from "../api/types";
import { Cell } from "../components/Cell";
import { Empty, SkeletonRows } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import {
  ActionBadge,
  actionHint,
  actions,
  actionShort,
  countsKnown,
  levelLabel,
  updateOnly,
} from "../components/LevelBadge";
import { ProductIcon } from "../components/ProductIcon";
import { formatDate, RelTime } from "../components/RelTime";
import { supportLine } from "../components/Support";
import { TrendChart } from "../components/TrendChart";
import { knownText } from "../components/Upgrade";
import type { ApiState } from "../data";
import { isPlainClick, Link, navigate, sep, usePageTitle } from "../router";

// rowClick follows a row's own target unless the click hit a link inside it.
export function rowClick(to: string) {
  return (e: MouseEvent<HTMLElement>) => {
    if (!isPlainClick(e)) return;
    const target = e.target as Element;
    if (target.closest("a, button, input, select, label")) return;
    navigate(to);
  };
}

// clip shortens a summary to what fits two lines of a table cell. No trailing
// whitespace: it would allow a line break before the link's chevron.
export function clip(text: string, max = 110): string {
  const t = text.trimEnd();
  if (t.length <= max) return t;
  const cut = t.slice(0, max);
  const space = cut.lastIndexOf(" ");
  return `${(space > max * 0.6 ? cut.slice(0, space) : cut).replace(/[\s,.;:]+$/, "")}…`;
}

function Running({ rows }: { rows: RunningRow[] }) {
  if (rows.length === 0) return <span className="text-faint">{"—"}</span>;
  return (
    <div className="flex flex-col gap-1">
      {rows.map((r) => {
        const s = supportLine(r);
        return (
          <div key={r.version}>
            <span className="ver">{r.version}</span>
            {s && (
              <span className={`l2${s.warn ? " warn-t" : ""}`}>{s.text}</span>
            )}
          </div>
        );
      })}
    </div>
  );
}

function Latest({ p }: { p: ProductRow }) {
  if (!p.latest) return <span className="text-faint">{"—"}</span>;
  // Running the latest says nothing here: open findings may still need it
  // patched, so only being behind is worth a line.
  const behind = p.running.some((r) => r.behind);
  // Only a latest with known vulnerabilities is worth a line here.
  const known =
    p.baselined && p.latestCheck && p.latestCheck.affected > 0
      ? knownText(p.latestCheck, p.checkScope, p.name)
      : null;
  return (
    <>
      <span className="ver">{p.latest}</span>
      {behind && <span className="l2 warn-t upd">update available</span>}
      {known && (
        // A long line may wrap, but only between its parts.
        <span className="l2 warn-t whitespace-normal">
          {known.text.split(" · ").map((part, i) => (
            <Fragment key={i}>
              {i > 0 && " · "}
              <span className="kv-part">{part}</span>
            </Fragment>
          ))}
        </span>
      )}
    </>
  );
}

// scanIncomplete reports an own image whose contents are not all read: zero
// open findings then means none found so far, not none.
export function scanIncomplete(p: Pick<ProductRow, "scan">): boolean {
  return p.scan !== null && !p.scan.complete;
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

// ScanMark flags an incomplete scan beside an Action; the first issue is its
// tooltip and read out with it.
function ScanMark({ p }: { p: Pick<ProductRow, "scan"> }) {
  const note = scanNotes(p.scan)[0];
  return (
    <span className="l2 warn-t whitespace-nowrap" title={note}>
      scan incomplete
      {note && <span className="sr-only">: {note}</span>}
    </span>
  );
}

// ProductAction is a product's Action badge; with an incomplete scan a clear
// level is no all-clear.
export function ProductAction({ p, title }: { p: ProductRow; title?: string }) {
  if (!scanIncomplete(p)) {
    return (
      <ActionBadge
        level={p.level}
        baselined={p.baselined}
        update={updateOnly(p)}
        title={title}
      />
    );
  }
  return (
    <>
      {p.level === "clear" && p.baselined ? (
        <span className="text-muted whitespace-nowrap">
          Nothing found so far
        </span>
      ) : (
        <ActionBadge level={p.level} baselined={p.baselined} title={title} />
      )}
      <ScanMark p={p} />
    </>
  );
}

// A product with nothing to do; one still in its first scan is not idle, nor
// is one with an update to install or an own image not fully read.
function isIdle(p: ProductRow): boolean {
  return (
    p.level === "clear" && p.baselined && !updateOnly(p) && !scanIncomplete(p)
  );
}

// Products with findings come first, most urgent action first, ties in
// watchlist order; one in its first scan with nothing found yet keeps its
// watchlist slot among them. Products with only an update follow in watchlist
// order, then the idle ones by name.
function ordered(products: ProductRow[]): ProductRow[] {
  const open = products.filter((p) => !isIdle(p) && !updateOnly(p));
  const ranked = open
    .filter((p) => p.level !== "clear")
    .sort(
      (a, b) =>
        actions.indexOf(a.level as Action) - actions.indexOf(b.level as Action),
    );
  let next = 0;
  const first = open.map((p) => (p.level === "clear" ? p : ranked[next++]));
  const idle = products
    .filter(isIdle)
    .sort((a, b) =>
      a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
    );
  return [...first, ...products.filter(updateOnly), ...idle];
}

const restClass: Partial<Record<Action, string>> = {
  nofix: "rest-nofix",
  watch: "text-faint",
};

// RestCounts is the count line of the Action cell (after the first scan note,
// if any): first how many findings ask for the product's own action, named,
// since a bare number in the badge read as nothing; then the other open
// counts. No fix in its urgency colour, to watch faint, the own count too. A
// line wraps between counts, never inside one.
function RestCounts({ p }: { p: ProductRow }) {
  const items: { key: string; text: string; cls?: string }[] = [];
  if (p.level !== "clear" && p.counts[p.level] > 0) {
    const own = p.counts[p.level];
    items.push({
      key: "own",
      text: `${own} finding${own === 1 ? "" : "s"}`,
      cls: restClass[p.level],
    });
  }
  for (const a of actions) {
    if (a === p.level || p.counts[a] === 0) continue;
    items.push({
      key: a,
      text: `${p.counts[a]} ${actionShort[a]}`,
      cls: restClass[a],
    });
  }
  if (items.length === 0) return null;
  return (
    <span className="l2 rest">
      {items.map((it, i) => (
        <Fragment key={it.key}>
          {i > 0 && " · "}
          <span
            className={["whitespace-nowrap", it.cls].filter(Boolean).join(" ")}
          >
            {it.text}
          </span>
        </Fragment>
      ))}
    </span>
  );
}

function ProductRowView({ p }: { p: ProductRow }) {
  // Before the first scan finds anything, zero everywhere is not yet known.
  const known = countsKnown(p);
  return (
    <tr
      className={isIdle(p) ? "go idle" : "go"}
      onClick={rowClick(`/p/${encodeURIComponent(p.id)}`)}
    >
      <Cell className="cell-head">
        <div className="prod">
          <ProductIcon product={p} />
          <div className="min-w-0">
            <Link to={`/p/${encodeURIComponent(p.id)}`}>{p.name}</Link>
            {p.note && <span className="l2">{p.note}</span>}
          </div>
        </div>
      </Cell>
      <Cell label="Running" className="whitespace-nowrap">
        <Running rows={p.running} />
      </Cell>
      <Cell label="Latest" className="whitespace-nowrap">
        <Latest p={p} />
      </Cell>
      <Cell label="Action" className={isIdle(p) ? "cell-sr" : undefined}>
        {isIdle(p) ? (
          <span className="sr-only">{levelLabel.clear}</span>
        ) : (
          <>
            <ProductAction
              p={p}
              title={p.level !== "clear" ? actionHint[p.level] : undefined}
            />
            {known && <RestCounts p={p} />}
          </>
        )}
      </Cell>
      <Cell
        label="Most urgent finding"
        className={p.newest ? "cell-wide" : "cell-wide cell-empty"}
      >
        {p.newest && (
          <>
            <Link
              className="lnk"
              to={`/v/${encodeURIComponent(p.newest.vulnId)}`}
              title={p.newest.summary}
            >
              {clip(p.newest.summary || p.newest.vulnId)}
            </Link>
            <span className="l2 code">
              {p.newest.vulnId}
              {sep}
              {formatDate(p.newest.firstSeen)}
            </span>
          </>
        )}
      </Cell>
    </tr>
  );
}

function Products({ data }: { data: OverviewData | undefined }) {
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Product</th>
            <th>Running</th>
            <th>Latest</th>
            <th
              className="th-help"
              title={actions
                .map((a) => `${levelLabel[a]}: ${actionHint[a]}`)
                .join("\n")}
            >
              Action
            </th>
            <th>Most urgent finding</th>
          </tr>
        </thead>
        <tbody>
          {data ? (
            ordered(data.products).map((p) => (
              <ProductRowView key={p.id} p={p} />
            ))
          ) : (
            <SkeletonRows cols={5} />
          )}
        </tbody>
      </table>
      {data && data.products.length === 0 && (
        <Empty>No products on the watchlist.</Empty>
      )}
    </div>
  );
}

const kindLabel: Record<string, string> = {
  "finding-new": "new",
  "level-up": "escalated",
  "level-down": "eased",
  "source-error": "source",
  "alert-sent": "push",
  "alert-failed": "push failed",
};

const kindClass: Record<string, string> = {
  kev: "kind-kev",
  exploit: "kind-kev",
  "finding-new": "kind-new",
  "level-up": "kind-new",
  release: "kind-rel",
  "source-error": "kind-warn",
  "alert-failed": "kind-warn",
};

function ActivityItem({
  a,
  products,
}: {
  a: ActivityRow;
  products: Map<string, ProductRow>;
}) {
  const p = products.get(a.productId);
  const to = a.vulnId
    ? `/v/${encodeURIComponent(a.vulnId)}`
    : a.productId
      ? `/p/${encodeURIComponent(a.productId)}`
      : "";
  return (
    <li
      className={to ? "go" : undefined}
      onClick={to ? rowClick(to) : undefined}
    >
      <RelTime at={a.at} className="when" />
      <span className={`kind ${kindClass[a.kind] ?? ""}`}>
        {kindLabel[a.kind] ?? a.kind.replace(/-/g, " ")}
      </span>
      <span className="who">
        {p ? (
          <>
            <ProductIcon product={p} size="sm" />
            <Link to={`/p/${encodeURIComponent(p.id)}`}>{p.name}</Link>
          </>
        ) : (
          a.productId
        )}
      </span>
      <span className="what">
        {a.vulnId ? (
          <Link to={`/v/${encodeURIComponent(a.vulnId)}`}>{a.text}</Link>
        ) : (
          a.text
        )}
      </span>
    </li>
  );
}

function Activity({ data }: { data: OverviewData }) {
  const products = new Map(data.products.map((p) => [p.id, p]));
  const rows = data.activity
    .slice()
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  if (rows.length === 0) return <Empty>Nothing happened yet.</Empty>;
  return (
    <ul className="act">
      {rows.map((a, i) => (
        <ActivityItem key={`${a.at}-${i}`} a={a} products={products} />
      ))}
    </ul>
  );
}

function SourceItem({ s }: { s: SourceRow }) {
  return (
    <div className="src">
      <span
        className={`dot ${s.healthy ? "dot-ok" : "dot-bad"}`}
        role="img"
        aria-label={s.healthy ? "healthy" : "failing"}
      />
      <span className="truncate">{s.source}</span>
      <span className="src-state">
        {!s.healthy && (
          <span className="text-danger">{s.error || "failing"}</span>
        )}
        {s.lastOk ? (
          <span>
            {s.healthy ? "" : "last ok "}
            <RelTime at={s.lastOk} />
          </span>
        ) : (
          <span>never ok</span>
        )}
      </span>
    </div>
  );
}

export function OverviewPage({ state }: { state: ApiState<OverviewData> }) {
  usePageTitle();
  const { data, error, reload } = state;
  const productsWith = (lv: Action) =>
    data ? data.products.filter((p) => p.counts[lv] > 0).length : 0;

  return (
    <>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      <div className="tiles">
        {actions.map((lv) => {
          const n = productsWith(lv);
          return (
            <Link
              key={lv}
              to={`/findings?level=${lv}`}
              className={`panel tile tile-${lv}`}
            >
              <div className="k">{levelLabel[lv]}</div>
              <div className="v">
                {data ? (
                  data.counts[lv]
                ) : (
                  <span className="skeleton skeleton-num" />
                )}
              </div>
              <div className="s">
                {data
                  ? n === 0
                    ? "none open"
                    : `across ${n} product${n === 1 ? "" : "s"}`
                  : String.fromCharCode(0xa0)}
              </div>
            </Link>
          );
        })}
      </div>

      <h2 className="h2">
        Products{" "}
        <small>
          what you run, what is current, what is open against your version
        </small>
      </h2>
      <Products data={data} />

      <h2 className="h2">
        Open over time <small>findings affecting your versions, per week</small>
      </h2>
      <div className="panel">
        {data ? (
          <TrendChart points={data.trend} />
        ) : (
          <div className="trend">
            <span className="skeleton skeleton-chart" />
          </div>
        )}
      </div>

      <div className="grid2">
        <section className="min-w-0">
          <h2 className="h2">
            Activity <small>findings, escalations, releases, pushes</small>
          </h2>
          <div className="panel">
            {data ? (
              <Activity data={data} />
            ) : (
              <span className="skeleton skeleton-block" />
            )}
          </div>
        </section>
        <section className="min-w-0">
          <h2 className="h2">
            Sources <small>last successful poll</small>
          </h2>
          <div className="panel">
            {data ? (
              data.sources.length > 0 ? (
                data.sources.map((s) => <SourceItem key={s.source} s={s} />)
              ) : (
                <Empty>No source polled yet.</Empty>
              )
            ) : (
              <span className="skeleton skeleton-block" />
            )}
          </div>
        </section>
      </div>
    </>
  );
}

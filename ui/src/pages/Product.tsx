// A product: what runs, where each release line stands, its components, and
// what is open against it.
import { getProduct } from "../api/client";
import type {
  ComponentRow,
  LineRow,
  ProductDetail,
  ProductHost,
  ProductRow,
  RunningRow,
  TargetCheck,
} from "../api/types";
import { Cell } from "../components/Cell";
import { Empty, SkeletonRows } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { FindingsTable } from "../components/FindingsTable";
import { HostLinks } from "../components/HostLinks";
import { actions, countsKnown, levelLabel } from "../components/LevelBadge";
import { isNotFound, NotFound } from "../components/NotFound";
import { ProductIcon } from "../components/ProductIcon";
import { Count, SupportText } from "../components/Support";
import { TrendChart } from "../components/TrendChart";
import { knownText } from "../components/Upgrade";
import { compareVersions } from "../components/VersionBar";
import { hostsOn, VersionsTable } from "../components/VersionsTable";
import { useApi } from "../data";
import { Link, sep, usePageTitle } from "../router";
import { ProductAction, scanIncomplete, scanNotes } from "./Overview";

const dash = <span className="text-faint">{"—"}</span>;

function Header({ d }: { d: ProductDetail }) {
  const p = d.product;
  const own = p.origin === "image";
  return (
    <div className="phead">
      <div className="prod min-w-0">
        <ProductIcon product={p} size="lg" />
        <div className="min-w-0">
          <h1 className="title my-0">{p.name}</h1>
          {p.note && <span className="l2">{p.note}</span>}
          {own && p.image && <span className="l2 code">{p.image}</span>}
          {own && p.repo && (
            <span className="l2">
              <a
                className="ext"
                href={`https://github.com/${p.repo}`}
                target="_blank"
                rel="noreferrer noopener"
              >
                {p.repo}
              </a>
            </span>
          )}
        </div>
      </div>
      <div className="phead-side">
        <ProductAction p={p} />
        {countsKnown(p) &&
          !(scanIncomplete(p) && p.level === "clear") &&
          actions.map((lv) => (
            <span key={lv} className="phead-cnt">
              <Count n={p.counts[lv]} level={lv} />
              {levelLabel[lv].toLowerCase()}
            </span>
          ))}
      </div>
    </div>
  );
}

// Known is what Radar knows about an upgrade target's own vulnerabilities,
// nothing before the first scan.
function Known({ p, c }: { p: ProductRow; c: TargetCheck | null }) {
  const k = p.baselined ? knownText(c, p.checkScope, p.name) : null;
  if (!k) return null;
  return (
    <span className={`l2 whitespace-normal${k.warn ? " warn-t" : ""}`}>
      {k.text}
    </span>
  );
}

function RunningTable({
  p,
  rows,
  hosts,
}: {
  p: ProductRow;
  rows: RunningRow[];
  hosts: ProductHost[];
}) {
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Running</th>
            <th>Support</th>
            <th>Latest in line</th>
            <th>Latest</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            // Only live hosts that report the version count; the watchlist's
            // own row carries no real host count.
            const on = hostsOn(hosts, r.version);
            return (
              <tr key={r.version}>
                <Cell className="cell-head">
                  <span className="ver">{r.version}</span>
                  <span className="l2">
                    line {r.line}
                    {on.length > 0 ? (
                      <>
                        {sep}
                        {on.length === 1 ? "1 host" : `${on.length} hosts`}
                        {sep}
                        <HostLinks hosts={on} />
                      </>
                    ) : (
                      !r.reported && (
                        <>
                          {sep}
                          from watchlist
                        </>
                      )
                    )}
                  </span>
                </Cell>
                <Cell label="Support">
                  <SupportText r={r} />
                </Cell>
                <Cell label="Latest in line" className="ver">
                  {r.latestInLine || dash}
                  {r.latestInLine && <Known p={p} c={r.latestInLineCheck} />}
                </Cell>
                <Cell label="Latest" className="ver">
                  {r.latest || dash}
                  {r.latest && <Known p={p} c={r.latestCheck} />}
                </Cell>
                <Cell label="Status">
                  {p.origin === "image" && !r.latest ? (
                    dash
                  ) : r.behind ? (
                    <span className="warn-t">update available</span>
                  ) : (
                    <span className="text-muted">up to date</span>
                  )}
                </Cell>
              </tr>
            );
          })}
        </tbody>
      </table>
      {rows.length === 0 && <Empty>No running version on the watchlist.</Empty>}
    </div>
  );
}

function LinesTable({
  lines,
  running,
}: {
  lines: LineRow[];
  running: RunningRow[];
}) {
  const sorted = lines.slice().sort((a, b) => compareVersions(b.line, a.line));
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Line</th>
            <th>Latest</th>
            <th>Support</th>
            <th>LTS</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((l) => {
            const mine = running
              .filter((r) => r.line === l.line)
              .map((r) => r.version);
            return (
              <tr key={l.line} className={l.running ? "row-you" : undefined}>
                <Cell className="cell-head">
                  <span className="ver">{l.line}</span>
                  {l.running && (
                    <span className="you">
                      in use{mine.length > 0 && `: ${mine.join(", ")}`}
                    </span>
                  )}
                </Cell>
                <Cell label="Latest" className="ver">
                  {l.latest || dash}
                </Cell>
                <Cell label="Support">
                  <SupportText r={l} quiet={!l.running} />
                </Cell>
                <Cell label="LTS">
                  {l.lts ? <span className="pill plain">LTS</span> : dash}
                </Cell>
              </tr>
            );
          })}
        </tbody>
      </table>
      {lines.length === 0 && <Empty>No release lines known yet.</Empty>}
    </div>
  );
}

const roleLabel: Record<ComponentRow["role"], string> = {
  self: "the product itself",
  managed: "managed dependency",
  plugin: "plugin",
  bundled: "bundled",
};

function ComponentsTable({
  components,
  running,
}: {
  components: ComponentRow[];
  running: RunningRow[];
}) {
  const several = running.length > 1;
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Component</th>
            <th>Version</th>
            {actions.map((lv) => (
              <th key={lv} className="num">
                {levelLabel[lv]}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {components.map((c) => (
            <tr key={c.name}>
              <Cell className="cell-head">
                {c.name}
                <span className="l2">{roleLabel[c.role] ?? c.role}</span>
                {c.role === "bundled"
                  ? c.ecosystem && (
                      <span className="l2 code">{c.ecosystem}</span>
                    )
                  : c.packages.length > 0 && (
                      <span className="l2 code">{c.packages.join(", ")}</span>
                    )}
              </Cell>
              <Cell label="Version" className="ver">
                {c.versions.length === 0
                  ? dash
                  : c.versions.map((v) => (
                      <span key={v.running} className="block">
                        {v.version || "—"}
                        {several && (
                          <span className="text-muted"> in {v.running}</span>
                        )}
                      </span>
                    ))}
              </Cell>
              {actions.map((lv) => (
                <Cell key={lv} className="num" label={levelLabel[lv]}>
                  <Count n={c.counts[lv]} level={lv} />
                </Cell>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// topAction is the index in actions of a component's most urgent open count,
// -1 when nothing is open.
function topAction(c: ComponentRow): number {
  return actions.findIndex((lv) => c.counts[lv] > 0);
}

const byName = (a: string, b: string) =>
  a.localeCompare(b, undefined, { sensitivity: "base" });

function versionsText(c: ComponentRow, several: boolean): string {
  return c.versions
    .map((v) =>
      several ? `${v.version || "—"} in ${v.running}` : v.version || "—",
    )
    .join(", ");
}

// ImageComponents lists an own image's affected components in the table,
// most urgent first; the rest, often hundreds, fold away by ecosystem.
function ImageComponents({
  components,
  running,
  partial,
}: {
  components: ComponentRow[];
  running: RunningRow[];
  partial: boolean;
}) {
  if (components.length === 0) {
    return (
      <div className="panel">
        <Empty>No contents read yet.</Empty>
      </div>
    );
  }
  const affected = components
    .filter((c) => topAction(c) >= 0)
    .sort((a, b) => topAction(a) - topAction(b) || byName(a.name, b.name));
  const rest = components.filter((c) => topAction(c) < 0);
  const groups = new Map<string, ComponentRow[]>();
  for (const c of rest) {
    const eco = c.ecosystem || "Other";
    groups.set(eco, [...(groups.get(eco) ?? []), c]);
  }
  const sorted = [...groups.entries()].sort(
    ([a, ac], [b, bc]) => bc.length - ac.length || byName(a, b),
  );
  const several = running.length > 1;
  const gap = String.fromCharCode(0x2002);
  return (
    <>
      {affected.length > 0 ? (
        <ComponentsTable components={affected} running={running} />
      ) : (
        <div className="panel">
          <Empty>
            {partial
              ? "No component with findings in the contents read so far."
              : "No component with findings."}
          </Empty>
        </div>
      )}
      {rest.length > 0 && (
        <details className="fold comp-more">
          <summary>{rest.length} more without findings</summary>
          <div className="panel">
            {sorted.map(([eco, list]) => (
              <section key={eco} className="comp-group">
                <h3 className="comp-eco">
                  {eco}
                  {gap}·{gap}
                  {list.length}
                </h3>
                <ul className="comp-list">
                  {list
                    .slice()
                    .sort((a, b) => byName(a.name, b.name))
                    .map((c) => (
                      <li key={c.name}>
                        <span className="comp-name">{c.name}</span>{" "}
                        <span className="ver text-muted">
                          {versionsText(c, several)}
                        </span>
                      </li>
                    ))}
                </ul>
              </section>
            ))}
          </div>
        </details>
      )}
    </>
  );
}

// ScanNotes says which parts of an own image's contents are not read.
function ScanNotes({ p }: { p: ProductRow }) {
  const notes = scanNotes(p.scan);
  if (notes.length === 0) return null;
  return (
    <ul className="scan-note" aria-label="Scan state">
      {notes.map((n) => (
        <li key={n}>{n}</li>
      ))}
    </ul>
  );
}

function Loading() {
  return (
    <div className="panel">
      <table className="t">
        <tbody>
          <SkeletonRows cols={5} rows={3} />
        </tbody>
      </table>
    </div>
  );
}

export function ProductPage({ id }: { id: string }) {
  const { data, error, reload } = useApi(async () => getProduct(id), [id]);
  const missing = !data && isNotFound(error);
  usePageTitle(missing ? "Not found" : (data?.product.name ?? id));
  if (missing) return <NotFound what="product" />;

  const running = data?.product.running ?? [];
  const against = running.map((r) => r.version).join(", ");
  const own = data?.product.origin === "image";
  const partial = data ? scanIncomplete(data.product) : false;
  return (
    <>
      <div className="crumb">
        <Link to="/">Overview</Link> / {data?.product.name ?? id}
      </div>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? <Header d={data} /> : <h1 className="title">{id}</h1>}
      {data && <ScanNotes p={data.product} />}

      <h2 className="h2">
        Running <small>your versions against the releases</small>
      </h2>
      {data ? (
        <RunningTable p={data.product} rows={running} hosts={data.hosts} />
      ) : (
        <Loading />
      )}

      {data?.product.baselined && !own && (
        <VersionsTable
          product={data.product}
          rows={data.versions}
          vulns={data.versionVulns}
          hosts={data.hosts}
        />
      )}

      {!own && (
        <>
          <h2 className="h2">
            Release lines <small>newest first</small>
          </h2>
          {data ? (
            <LinesTable lines={data.lines} running={running} />
          ) : (
            <Loading />
          )}
        </>
      )}

      {data && own && (
        <>
          <h2 className="h2">
            Components <small>read from the image, with findings first</small>
          </h2>
          <ImageComponents
            components={data.components}
            running={running}
            partial={partial}
          />
        </>
      )}

      {data && !own && data.components.length > 1 && (
        <>
          <h2 className="h2">
            Components{" "}
            <small>
              looked up on their own, at the version your release carries
            </small>
          </h2>
          <ComponentsTable components={data.components} running={running} />
        </>
      )}

      <h2 className="h2">
        Open findings{" "}
        <small>
          {against ? `against ${against}` : "against your versions"}
        </small>
      </h2>
      <FindingsTable
        findings={data?.findings}
        showProduct={false}
        skeletonRows={3}
        empty={
          partial
            ? "Nothing open in the contents read so far."
            : "Nothing open against your versions."
        }
      />

      <h2 className="h2">
        Open over time <small>findings against your versions, per week</small>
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

      {data && (
        <details className="fold">
          <summary className="h2">
            Recently resolved <small>{data.resolved.length}</small>
          </summary>
          <FindingsTable
            findings={data.resolved}
            showProduct={false}
            empty="Nothing resolved yet."
          />
        </details>
      )}
    </>
  );
}

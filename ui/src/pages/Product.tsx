// A product: what runs, where each release line stands, its components, and
// what is open against it.
import { Fragment } from "react";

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
import { LevelBadge, levelLabel, levels } from "../components/LevelBadge";
import { isNotFound, NotFound } from "../components/NotFound";
import { ProductIcon } from "../components/ProductIcon";
import { Count, SupportText } from "../components/Support";
import { TrendChart } from "../components/TrendChart";
import { knownText } from "../components/Upgrade";
import { compareVersions } from "../components/VersionBar";
import { VersionsTable } from "../components/VersionsTable";
import { useApi } from "../data";
import { Link, sep, usePageTitle } from "../router";
import { hostUrl } from "./Hosts";

const dash = <span className="text-faint">{"—"}</span>;

function Header({ d }: { d: ProductDetail }) {
  const p = d.product;
  return (
    <div className="phead">
      <div className="prod min-w-0">
        <ProductIcon product={p} size="lg" />
        <div className="min-w-0">
          <h1 className="title my-0">{p.name}</h1>
          {p.note && <span className="l2">{p.note}</span>}
        </div>
      </div>
      <div className="phead-side">
        <LevelBadge level={p.level} />
        {p.baselined ? (
          levels.map((lv) => (
            <span key={lv} className="phead-cnt">
              <Count n={p.counts[lv]} level={lv} />
              {levelLabel[lv].toLowerCase()}
            </span>
          ))
        ) : (
          <span className="text-muted">first scan running</span>
        )}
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

// hostLinksMax is how many hosts a running row names before "+N more".
const hostLinksMax = 5;

// HostLinks names the hosts reported running a version; silent and dropped
// ones step back.
function HostLinks({ hosts }: { hosts: ProductHost[] }) {
  const shown = hosts.slice(0, hostLinksMax);
  const more = hosts.length - shown.length;
  return (
    <>
      {shown.map((h, i) => (
        <Fragment key={h.name}>
          {i > 0 && ", "}
          <Link
            className={
              h.state === "stale" || h.state === "dropped"
                ? "lnk text-faint"
                : "lnk"
            }
            to={hostUrl(h.name)}
          >
            {h.name}
          </Link>
        </Fragment>
      ))}
      {more > 0 && ` +${more} more`}
    </>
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
            const on = hosts.filter((h) => h.version === r.version);
            return (
              <tr key={r.version}>
                <Cell className="cell-head">
                  <span className="ver">{r.version}</span>
                  <span className="l2">
                    line {r.line}
                    {sep}
                    {r.hosts === 1 ? "1 host" : `${r.hosts} hosts`}
                    {on.length > 0 && (
                      <>
                        {sep}
                        <HostLinks hosts={on} />
                      </>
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
                  {r.behind ? (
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
            {levels.map((lv) => (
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
                {c.packages.length > 0 && (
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
              {levels.map((lv) => (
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
  return (
    <>
      <div className="crumb">
        <Link to="/">Overview</Link> / {data?.product.name ?? id}
      </div>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? <Header d={data} /> : <h1 className="title">{id}</h1>}

      <h2 className="h2">
        Running <small>your versions against the releases</small>
      </h2>
      {data ? (
        <RunningTable p={data.product} rows={running} hosts={data.hosts} />
      ) : (
        <Loading />
      )}

      {data?.product.baselined && (
        <VersionsTable
          product={data.product}
          rows={data.versions}
          vulns={data.versionVulns}
        />
      )}

      <h2 className="h2">
        Release lines <small>newest first</small>
      </h2>
      {data ? <LinesTable lines={data.lines} running={running} /> : <Loading />}

      {data && data.components.length > 1 && (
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
        empty="Nothing open against your versions."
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

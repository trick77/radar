// A product: what runs, what each upgrade would leave open, how long findings
// have been open, and where its components and release lines stand.
import { getProduct } from "../api/client";
import type {
  ComponentRow,
  LineRow,
  ProductDetail,
  ProductRow,
  RunningRow,
} from "../api/types";
import { Cell } from "../components/Cell";
import { Dot } from "../components/Dot";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { AxisLabels, ExposureBars, ExposureKey } from "../components/Exposure";
import { FindingsTable } from "../components/FindingsTable";
import { HostLinks } from "../components/HostLinks";
import { actions, LevelBadge, levelLabel } from "../components/LevelBadge";
import { isNotFound, NotFound } from "../components/NotFound";
import { ProductIcon } from "../components/ProductIcon";
import { useNow } from "../components/RelTime";
import { ReplaceRunning } from "../components/SetRunning";
import { Count, supportWarning, SupportText } from "../components/Support";
import { knownCount } from "../components/Upgrade";
import { UpgradeSteps } from "../components/UpgradeSteps";
import { compareVersions } from "../components/VersionBar";
import { hostsOn, VersionsTable } from "../components/VersionsTable";
import { useApi } from "../data";
import { Link, usePageTitle } from "../router";
import { beingChecked, scanIncomplete, scanNotes } from "./Overview";

const dash = <span className="text-faint">{"—"}</span>;

// Running is a sentence about one running version: where it runs, what is open
// against it, whether its line is still supported.
function Running({
  d,
  r,
  reload,
}: {
  d: ProductDetail;
  r: RunningRow;
  reload: () => void;
}) {
  const p = d.product;
  // Only live hosts that report the version count; a version set by hand
  // carries no host count.
  const on = hostsOn(d.hosts, r.version);
  const n = d.findings.filter((f) => f.running === r.version).length;
  let open = "nothing open";
  if (n > 0) open = `with ${n} open ${n === 1 ? "finding" : "findings"}`;
  else if (!p.baselined) open = "first scan running";
  else if (r.pending) open = "being checked";
  else if (scanIncomplete(p)) open = "nothing found so far";
  const support = supportWarning(r);
  return (
    <p className="lead">
      You run <span className="ver">{r.version}</span>
      {on.length > 0 ? (
        <>
          {" "}
          on <HostLinks hosts={on} />
        </>
      ) : (
        !r.reported && " (set by hand)"
      )}
      , {open}.{support && <span className="warn-t"> {support}.</span>}
      {n === 0 && r.behind && r.latest && (
        <>
          {" "}
          <span className="ver">{r.latest}</span> is out
          {r.latestCheck && r.latestCheck.affected > 0 && (
            <span className="warn-t">
              , with {knownCount(r.latestCheck.affected)} of its own
            </span>
          )}
          .{" "}
          <ReplaceRunning
            product={p}
            running={r}
            to={r.latest}
            label="I run this now"
            onDone={reload}
          />
        </>
      )}
    </p>
  );
}

function Header({ d, reload }: { d: ProductDetail; reload: () => void }) {
  const p = d.product;
  const own = p.origin === "image";
  return (
    <>
      <div className="phead">
        <ProductIcon product={p} size="lg" />
        <h1 className="title">{p.name}</h1>
        {p.level !== "clear" && <LevelBadge level={p.level} />}
        {p.note && <span className="text-muted">{p.note}</span>}
      </div>
      {own && (p.image || p.repo) && (
        <p className="srcline">
          {p.image && <span className="code">{p.image}</span>}
          {p.repo && (
            <a
              className="ext"
              href={`https://github.com/${p.repo}`}
              target="_blank"
              rel="noreferrer noopener"
            >
              {p.repo}
            </a>
          )}
        </p>
      )}
      {p.running.map((r) => (
        <Running key={r.version} d={d} r={r} reload={reload} />
      ))}
      {p.running.length === 0 && (
        <p className="lead">No running version set.</p>
      )}
    </>
  );
}

function OpenForHowLong({ d }: { d: ProductDetail }) {
  const now = useNow();
  if (d.exposure.length === 0) return null;
  return (
    <>
      <div className="sec">
        <h2 className="h2">Open for how long</h2>
        <p>one bar per finding</p>
        <ExposureKey />
      </div>
      <div className="panel pad">
        <AxisLabels now={now} />
        <ExposureBars rows={d.exposure} name={d.product.name} now={now} />
      </div>
    </>
  );
}

// supportTone is red only for an ended line that runs: the rest of the ended
// ones are history. Without a date SupportText calls the support unknown.
function supportTone(l: LineRow) {
  if (!l.eol) return undefined;
  if (l.support === "supported") return "ok";
  if (l.support === "ending") return "warn";
  return l.support === "eol" && l.running ? "bad" : undefined;
}

function LinesTable({
  lines,
  running,
}: {
  lines: LineRow[];
  running: RunningRow[];
}) {
  if (lines.length === 0) return <Empty>No release lines known yet.</Empty>;
  const sorted = lines.slice().sort((a, b) => compareVersions(b.line, a.line));
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Line</th>
            <th>Latest</th>
            <th>Support</th>
            <th>Long-term support</th>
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
                  <Dot tone={supportTone(l)} />
                  <SupportText r={l} quiet={!l.running} />
                </Cell>
                <Cell label="Long-term support">{l.lts ? "yes" : dash}</Cell>
              </tr>
            );
          })}
        </tbody>
      </table>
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
              <th key={lv}>{levelLabel[lv]}</th>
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
                <Cell key={lv} label={levelLabel[lv]}>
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
  if (components.length === 0) return <Empty>No contents read yet.</Empty>;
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
        <Empty>
          {partial
            ? "No component with findings in the contents read so far."
            : "No component with findings."}
        </Empty>
      )}
      {rest.length > 0 && (
        <details className="fold comp-more">
          <summary>{rest.length} more without findings</summary>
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
                      <span>{c.name}</span>{" "}
                      <span className="ver text-muted">
                        {versionsText(c, several)}
                      </span>
                    </li>
                  ))}
              </ul>
            </section>
          ))}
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

function Body({ d, reload }: { d: ProductDetail; reload: () => void }) {
  const p = d.product;
  const own = p.origin === "image";
  const partial = scanIncomplete(p);
  let empty = "Nothing open against your versions.";
  if (!p.baselined) empty = "Nothing found yet, the first scan is running.";
  else if (beingChecked(p))
    empty = "Nothing found yet, a running version is being checked.";
  else if (partial) empty = "Nothing open in the contents read so far.";
  return (
    <>
      <Header d={d} reload={reload} />
      <ScanNotes p={p} />
      <UpgradeSteps
        product={p}
        self={d.components.find((c) => c.role === "self")?.name ?? ""}
        findings={d.findings}
        versions={d.versions}
        vulns={d.versionVulns}
        lines={d.lines}
        onDone={reload}
      />
      <OpenForHowLong d={d} />

      <h2 className="h2">Open findings</h2>
      <FindingsTable findings={d.findings} showProduct={false} empty={empty} />

      {own && (
        <>
          <h2 className="h2">
            Components <small>read from the image, with findings first</small>
          </h2>
          <ImageComponents
            components={d.components}
            running={p.running}
            partial={partial}
          />
        </>
      )}
      {!own && d.components.length > 1 && (
        <>
          <h2 className="h2">
            Components{" "}
            <small>
              looked up on their own, at the version your release carries
            </small>
          </h2>
          <ComponentsTable components={d.components} running={p.running} />
        </>
      )}
      {!own && p.baselined && (
        <VersionsTable
          product={p}
          rows={d.versions}
          vulns={d.versionVulns}
          hosts={d.hosts}
          onDone={reload}
        />
      )}
      {!own && (
        <>
          <h2 className="h2">Release lines</h2>
          <LinesTable lines={d.lines} running={p.running} />
        </>
      )}

      <details className="fold">
        <summary className="h2">
          Recently resolved <small>{d.resolved.length}</small>
        </summary>
        <FindingsTable
          findings={d.resolved}
          showProduct={false}
          empty="Nothing resolved yet."
        />
      </details>
    </>
  );
}

export function ProductPage({ id }: { id: string }) {
  const { data, error, reload } = useApi(async () => getProduct(id), [id]);
  const missing = !data && isNotFound(error);
  usePageTitle(missing ? "Not found" : (data?.product.name ?? id));
  if (missing) return <NotFound what="product" />;
  return (
    <>
      <div className="crumb">
        <Link to="/">Overview</Link> / {data?.product.name ?? id}
      </div>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? (
        <Body d={data} reload={reload} />
      ) : (
        <>
          {/* The header's row with an empty icon: the title stays where it is
              when the name comes. */}
          <div className="phead">
            <span className="ico ico-lg" aria-hidden="true" />
            <h1 className="title">{id}</h1>
          </div>
          {!error &&
            [1, 2].map((i) => (
              <span key={i} className="skeleton skeleton-block" />
            ))}
        </>
      )}
    </>
  );
}

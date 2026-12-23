// The checked versions of a product, per release line, collapsed to the
// versions where something changes.
import { useState } from "react";

import type {
  ProductHost,
  ProductRow,
  Severity,
  VersionRow,
  VulnRef,
} from "../api/types";
import { Link, sep } from "../router";
import { Cell } from "./Cell";
import { HostLinks } from "./HostLinks";
import { formatDate } from "./RelTime";
import {
  removeChoice,
  replaceChoice,
  type SetChoice,
  SetRunning,
} from "./SetRunning";
import { SeverityWord } from "./SignalChips";
import { knownCount } from "./Upgrade";
import { compareVersions } from "./VersionBar";

// hostsOn is the hosts reported running a version, without the dropped ones:
// silent past the drop age, they no longer count, as in the hub's own count.
export function hostsOn(hosts: ProductHost[], version: string): ProductHost[] {
  return hosts.filter((h) => h.version === version && h.state !== "dropped");
}

export type LineItem =
  | { kind: "row"; row: VersionRow }
  // A gap holds versions equal to same, the version shown right above it;
  // older marks the run of versions below the lowest running one instead.
  | { kind: "gap"; rows: VersionRow[]; same?: VersionRow; older?: boolean };

export type LineGroup = { line: string; rows: VersionRow[]; items: LineItem[] };

// state is what a version knows about its vulnerabilities, equal for two
// versions exactly when nothing changes between them.
function state(r: VersionRow): string {
  if (!r.checked) return "-";
  return `${r.affected.join(",")}|${r.unknown.join(",")}|${r.complete}`;
}

// groupVersions splits rows (newest first) into release lines and collapses
// each line to the versions shown by default and gaps of hidden ones. A version
// shows when it starts a new state (differs from the next newer one of its
// line), runs, is a latest, or was not checked; a gap of one version is shown
// as its row instead.
export function groupVersions(rows: VersionRow[]): LineGroup[] {
  const byLine = new Map<string, VersionRow[]>();
  for (const r of rows) {
    const g = byLine.get(r.line);
    if (g) g.push(r);
    else byLine.set(r.line, [r]);
  }
  const groups: LineGroup[] = [];
  for (const [line, rs] of byLine) {
    let lowest = -1;
    rs.forEach((r, i) => {
      if (r.running) lowest = i;
    });
    const top = lowest >= 0 ? rs.slice(0, lowest + 1) : rs;
    const older = lowest >= 0 ? rs.slice(lowest + 1) : [];
    const items: LineItem[] = [];
    let gap: VersionRow[] = [];
    let above: VersionRow | undefined;
    const flush = () => {
      if (gap.length === 1) items.push({ kind: "row", row: gap[0] });
      else if (gap.length > 1)
        items.push({ kind: "gap", rows: gap, same: above });
      gap = [];
    };
    top.forEach((r, i) => {
      const newer = rs[i - 1];
      const shown =
        r.running ||
        r.latest ||
        r.latestInLine ||
        !r.checked ||
        newer === undefined ||
        state(newer) !== state(r);
      if (shown) {
        flush();
        items.push({ kind: "row", row: r });
        above = r;
      } else gap.push(r);
    });
    flush();
    if (older.length > 0) items.push({ kind: "gap", rows: older, older: true });
    groups.push({ line, rows: rs, items });
  }
  return groups;
}

// compareTarget is the running version a row is compared with: the one of its
// line, else the product's only one, else none; none either when that one was
// not checked, as its empty lists mean nothing.
function compareTarget(
  row: VersionRow,
  running: VersionRow[],
): VersionRow | null {
  const same = running.filter((r) => r.line === row.line);
  let t: VersionRow | null = null;
  if (same.length === 1) t = same[0];
  else if (same.length === 0 && running.length === 1) t = running[0];
  return t?.checked ? t : null;
}

// compareWithRunning counts the affecting vulns a row lacks against the running
// version it is compared with and those it adds; null when there is none.
export function compareWithRunning(
  row: VersionRow,
  running: VersionRow[],
): { fewer: number; added: number } | null {
  const t = compareTarget(row, running);
  if (!t) return null;
  const mine = new Set(row.affected);
  const theirs = new Set(t.affected);
  return {
    fewer: t.affected.filter((id) => !mine.has(id)).length,
    added: row.affected.filter((id) => !theirs.has(id)).length,
  };
}

const releases = (n: number) => `${n} ${n === 1 ? "release" : "releases"}`;

const dash = <span className="text-faint">{"—"}</span>;

// noneText says a version has no known vulnerability; with only the product
// itself checked it says so, as its managed libraries were not looked at.
function noneText(p: ProductRow, line = false): string {
  if (p.checkScope === "self") return `none known in ${p.name} itself`;
  return line ? "none with known vulnerabilities" : "no known vulnerabilities";
}

// lineSummary says how many checked versions of a line have known
// vulnerabilities, and how many still wait for their advisory data.
function lineSummary(rows: VersionRow[], p: ProductRow): string {
  const checked = rows.filter((r) => r.checked);
  if (checked.length === 0) return "not checked";
  const partial = checked.filter((r) => !r.complete).length;
  const tail = partial > 0 ? `${sep}${partial} not fully checked` : "";
  const hit = checked.filter((r) => r.affected.length > 0);
  if (hit.length === 0) return `${noneText(p, true)}${tail}`;
  const n = hit[0].affected.length;
  if (
    hit.length === checked.length &&
    checked.every((r) => r.affected.length === n)
  )
    return `all with ${knownCount(n)}${tail}`;
  return `${hit.length} of ${checked.length} with known vulnerabilities${tail}`;
}

// gapState is what every version of a gap has, all of them alike.
function gapState(r: VersionRow, p: ProductRow): string {
  const a = r.affected.length;
  const u = r.unknown.length;
  if (a === 0 && u === 0) return r.complete ? noneText(p) : "not fully checked";
  const parts = [];
  if (a > 0) parts.push(`${a} affected each`);
  if (u > 0) parts.push(`${u} unverified each`);
  return parts.join(" · ") + (r.complete ? "" : ", not fully checked");
}

function gapText(
  g: { rows: VersionRow[]; same?: VersionRow; older?: boolean },
  p: ProductRow,
): string {
  // Rows run newest first; the label reads oldest first.
  const newest = g.rows[0].version;
  const oldest = g.rows[g.rows.length - 1].version;
  const range = g.rows.length === 1 ? newest : `${oldest} – ${newest}`;
  const n = g.rows.length;
  if (g.older)
    return `${n} older ${n === 1 ? "release" : "releases"} (${range})`;
  const same = g.same ? `, same as ${g.same.version}` : "";
  return `${range} · ${releases(n)}${same} · ${gapState(g.rows[0], p)}`;
}

const severities: string[] = ["low", "medium", "high", "critical"];

function SevChip({ s }: { s: string }) {
  if (severities.includes(s)) return <SeverityWord severity={s as Severity} />;
  if (!s || s === "none") return null;
  return <span className="pill">{s}</span>;
}

function VulnList({
  row,
  target,
  vulns,
}: {
  row: VersionRow;
  target: VersionRow | null;
  vulns: Record<string, VulnRef>;
}) {
  const hasAffected = new Set(target?.affected ?? []);
  const hasAny = new Set([
    ...(target?.affected ?? []),
    ...(target?.unknown ?? []),
  ]);
  const mark = !!target && !row.running;
  const items = [
    ...row.affected.map((id) => ({
      id,
      unverified: false,
      isNew: mark && !hasAffected.has(id),
    })),
    ...row.unknown.map((id) => ({
      id,
      unverified: true,
      isNew: mark && !hasAny.has(id),
    })),
  ];
  return (
    <ul className="vlist">
      {items.map((it) => {
        const v = vulns[it.id];
        return (
          <li key={it.id}>
            <Link className="code" to={`/v/${encodeURIComponent(it.id)}`}>
              {it.id}
            </Link>
            <span className="pills">
              {v && <SevChip s={v.severity} />}
              {it.unverified && <span className="pill">unverified</span>}
              {it.isNew && <span className="pill warn-t">new</span>}
            </span>
            {v?.summary && <span className="vlist-sum">{v.summary}</span>}
          </li>
        );
      })}
    </ul>
  );
}

function KnownCell({
  row,
  none,
  open,
  onToggle,
}: {
  row: VersionRow;
  none: string;
  open: boolean;
  onToggle: () => void;
}) {
  if (!row.checked) return <span className="text-muted">not checked</span>;
  const a = row.affected.length;
  const u = row.unknown.length;
  const partial = row.complete ? "" : " (not fully checked)";
  if (a === 0 && u === 0)
    return (
      <span className="text-muted">
        {none}
        {partial}
      </span>
    );
  const parts = [];
  if (a > 0)
    parts.push(
      <span key="a" className="warn-t">
        {a} affected
      </span>,
    );
  if (u > 0) {
    if (parts.length > 0) parts.push(" · ");
    parts.push(
      <span key="u" className="text-muted">
        {u} unverified
      </span>,
    );
  }
  return (
    <button
      type="button"
      className="vtoggle"
      aria-expanded={open}
      onClick={onToggle}
    >
      {parts}
      {partial && <span className="text-muted">{partial}</span>}
    </button>
  );
}

function CompareCell({
  row,
  running,
}: {
  row: VersionRow;
  running: VersionRow[];
}) {
  if (row.running) return <span className="text-muted">yours</span>;
  const c = compareWithRunning(row, running);
  if (!c) return null;
  if (c.fewer === 0 && c.added === 0)
    return <span className="text-muted">same</span>;
  const parts = [];
  if (c.fewer > 0)
    parts.push(
      <span key="f" className="text-success">
        {c.fewer} fewer
      </span>,
    );
  if (c.added > 0) {
    if (parts.length > 0) parts.push(", ");
    parts.push(
      <span key="a" className="warn-t">
        {c.added} new
      </span>,
    );
  }
  return <>{parts}</>;
}

// SetVersion changes what runs from a release's row: a release not running can
// be set, one set by hand removed. Nothing for what only an agent reports.
function SetVersion({
  product,
  row,
  onDone,
}: {
  product: ProductRow;
  row: VersionRow;
  onDone?: () => void;
}) {
  if (product.origin !== "file") return null;
  const v = row.version;
  const manual = product.running.filter((r) => r.manual);
  let label = "Set as running";
  let choices: SetChoice[];
  if (row.running) {
    const own = manual.find((r) => r.version === v);
    if (!own) return null;
    label = "Remove";
    choices = [removeChoice(own)];
  } else {
    const word = product.running.length > 0 ? "Also" : "Now";
    choices = [
      ...manual.map((r) => replaceChoice(r, v)),
      { label: "Add", question: `${word} running ${v}?`, from: "", to: v },
    ];
  }
  return (
    <SetRunning
      productId={product.id}
      label={label}
      choices={choices}
      onDone={onDone}
    />
  );
}

function VersionLine({
  product,
  row,
  running,
  vulns,
  hosts,
  none,
  open,
  onToggle,
  onDone,
}: {
  product: ProductRow;
  row: VersionRow;
  running: VersionRow[];
  vulns: Record<string, VulnRef>;
  hosts: ProductHost[];
  none: string;
  open: boolean;
  onToggle: () => void;
  onDone?: () => void;
}) {
  // reported is true when a source other than the hand-set entry lists the
  // version.
  const reported = product.running.some(
    (v) => v.version === row.version && v.reported,
  );
  const ids = row.affected.length + row.unknown.length;
  const cmp = row.running || compareWithRunning(row, running) !== null;
  const on = row.running ? hostsOn(hosts, row.version) : [];
  return (
    <>
      <tr className={row.running ? "row-you" : undefined}>
        <Cell className="cell-head">
          <span className="ver">{row.version}</span>
          <span className="pills vpills">
            {row.running && (
              <span className="pill">
                in use
                {on.length === 0 && !reported && " · set by hand"}
              </span>
            )}
            {row.latestInLine && <span className="pill">latest in line</span>}
            {row.latest && <span className="pill">latest</span>}
          </span>
          <SetVersion product={product} row={row} onDone={onDone} />
          {on.length > 0 && (
            <span className="l2">
              <HostLinks hosts={on} />
            </span>
          )}
        </Cell>
        <Cell label="Released" className="ver">
          {row.published ? formatDate(row.published) : dash}
        </Cell>
        <Cell label="Known vulnerabilities">
          <KnownCell row={row} none={none} open={open} onToggle={onToggle} />
        </Cell>
        <Cell label={cmp ? "Compared with yours" : undefined}>
          <CompareCell row={row} running={running} />
        </Cell>
      </tr>
      {open && ids > 0 && (
        <tr className={`vsub${row.running ? " row-you" : ""}`}>
          <Cell className="cell-head" colSpan={4}>
            <VulnList
              row={row}
              target={compareTarget(row, running)}
              vulns={vulns}
            />
          </Cell>
        </tr>
      )}
    </>
  );
}

// VersionsTable is the Versions section of a product page, nothing when no
// version was checked.
export function VersionsTable({
  product,
  rows,
  vulns,
  hosts = [],
  onDone,
}: {
  product: ProductRow;
  rows: VersionRow[];
  vulns: Record<string, VulnRef>;
  hosts?: ProductHost[];
  // onDone runs after the running versions were changed.
  onDone?: () => void;
}) {
  const [open, setOpen] = useState<Set<string>>(() => new Set());
  if (!rows.some((r) => r.checked)) return null;

  const toggle = (key: string) =>
    setOpen((s) => {
      const n = new Set(s);
      if (n.has(key)) n.delete(key);
      else n.add(key);
      return n;
    });

  const running = rows.filter((r) => r.running);
  const highest = running.reduce<string>(
    (a, r) => (a === "" || compareVersions(r.version, a) > 0 ? r.version : a),
    "",
  );
  const checked = rows.filter(
    (r) =>
      r.checked && (highest === "" || compareVersions(r.version, highest) > 0),
  ).length;
  const head =
    highest === ""
      ? `${releases(checked)} checked`
      : `${checked} newer ${checked === 1 ? "release" : "releases"} checked`;

  const groups = groupVersions(rows);
  const row = (r: VersionRow) => {
    const key = `v|${r.version}`;
    return (
      <VersionLine
        key={key}
        product={product}
        row={r}
        running={running}
        vulns={vulns}
        hosts={hosts}
        none={noneText(product)}
        open={open.has(key)}
        onToggle={() => toggle(key)}
        onDone={onDone}
      />
    );
  };

  let footer = `From the advisories Radar has stored. "No known" is not "safe": fresh releases have no advisories yet.`;
  if (product.checkScope === "self")
    footer += ` Checked for ${product.name} itself; managed libraries are checked at your version only.`;
  if (rows.some((r) => r.checked && !r.complete))
    footer += ` Rows marked "not fully checked" wait for their advisory data.`;

  return (
    <>
      <h2 className="h2">
        Versions <small>{head}</small>
      </h2>
      <div className="panel">
        <table className="t t-cards vtable">
          <thead>
            <tr>
              <th>Version</th>
              <th>Released</th>
              <th>Known vulnerabilities</th>
              <th>Compared with yours</th>
            </tr>
          </thead>
          {groups.map((g) => {
            const mine = g.rows.some((r) => r.running);
            return (
              <tbody key={g.line}>
                <tr className="vline">
                  <Cell className="cell-head" colSpan={4}>
                    <span className="ver">{g.line || "other"}</span>
                    {sep}
                    {releases(g.rows.length)}
                    {sep}
                    {lineSummary(g.rows, product)}
                    {mine && (
                      <>
                        {sep}
                        <span className="text-ink">your line</span>
                      </>
                    )}
                  </Cell>
                </tr>
                {g.items.map((it) => {
                  if (it.kind === "row") return row(it.row);
                  const key = `g|${g.line}|${it.rows[0].version}`;
                  const isOpen = open.has(key);
                  return [
                    <tr key={key} className="vgap">
                      <Cell className="cell-head" colSpan={4}>
                        <button
                          type="button"
                          className="vtoggle vgap-btn"
                          aria-expanded={isOpen}
                          onClick={() => toggle(key)}
                        >
                          <span className="text-muted">
                            {isOpen ? "▾" : "▸"}
                          </span>{" "}
                          {gapText(it, product)}
                        </button>
                      </Cell>
                    </tr>,
                    ...(isOpen ? it.rows.map(row) : []),
                  ];
                })}
              </tbody>
            );
          })}
        </table>
      </div>
      <p className="vfoot">{footer}</p>
    </>
  );
}

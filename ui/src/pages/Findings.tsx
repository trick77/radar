// Findings: every open finding, filtered by level, product and text; the
// filters live in the URL query.
import { useEffect, useRef, useState } from "react";

import { getFindings } from "../api/client";
import type { FindingParams, FindingRow, Level, Overview } from "../api/types";
import { Cell } from "../components/Cell";
import { Empty, SkeletonRows } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import {
  isLevel,
  LevelBadge,
  levelLabel,
  levels,
} from "../components/LevelBadge";
import { ProductIcon } from "../components/ProductIcon";
import { age, formatDate, useNow } from "../components/RelTime";
import { SignalChips } from "../components/SignalChips";
import { useApi, type ApiState } from "../data";
import { Link, navigate, usePageTitle } from "../router";
import { clip, rowClick } from "./Overview";

export const searchDelayMs = 250;

export function paramsFrom(query: URLSearchParams): FindingParams {
  const level = query.get("level");
  return {
    level: isLevel(level) ? level : undefined,
    product: query.get("product") || undefined,
    q: query.get("q") || undefined,
    resolved: query.get("resolved") === "1",
  };
}

// findingsUrl is the page's URL for params, unset ones left out.
export function findingsUrl(p: FindingParams): string {
  const q = new URLSearchParams();
  if (p.level) q.set("level", p.level);
  if (p.product) q.set("product", p.product);
  if (p.q) q.set("q", p.q);
  if (p.resolved) q.set("resolved", "1");
  const s = q.toString();
  return s ? `/findings?${s}` : "/findings";
}

const nbsp = String.fromCharCode(0xa0);

export function epssText(epss: number | null): string {
  return epss === null ? "—" : `${(epss * 100).toFixed(1)}${nbsp}%`;
}

function FindingRowView({
  f,
  product,
  now,
}: {
  f: FindingRow;
  product: { id: string; name: string; kind: string; icon: string };
  now: number;
}) {
  const to = `/v/${encodeURIComponent(f.vulnId)}`;
  const showComponent = f.component !== f.productId || f.version !== f.running;
  const quiet = f.muted || f.resolvedAt !== null;
  return (
    <tr className={`go${quiet ? " quiet" : ""}`} onClick={rowClick(to)}>
      <Cell label="Action">
        <LevelBadge level={f.level} />
      </Cell>
      <Cell className="cell-head cell-wide">
        <Link className="lnk" to={to} title={f.summary}>
          {clip(f.summary || f.vulnId)}
        </Link>
        <span className="l2 code">{f.vulnId}</span>
      </Cell>
      <Cell label="Product">
        <div className="prod">
          <ProductIcon product={product} size="sm" />
          <div className="min-w-0">
            {f.productName}
            {showComponent && (
              <span className="l2 whitespace-nowrap">
                {f.component} <span className="code">{f.version}</span>
              </span>
            )}
          </div>
        </div>
      </Cell>
      <Cell label="Signals">
        <SignalChips finding={f} />
      </Cell>
      <Cell label="Attack needs" className="atk">
        {f.needs || <span className="text-faint">{"—"}</span>}
      </Cell>
      <Cell label="EPSS" className="num whitespace-nowrap">
        {epssText(f.signals.epss)}
      </Cell>
      <Cell label="Upgrade" className="ver">
        {f.fixedIn ? (
          `→ ${f.fixedIn}`
        ) : (
          <span className="font-sans text-muted">no fix yet</span>
        )}
      </Cell>
      <Cell label="Open for" className="whitespace-nowrap">
        {f.resolvedAt ? (
          <>
            resolved
            <span className="l2">{formatDate(f.resolvedAt)}</span>
          </>
        ) : (
          <>
            {age(f.firstSeen, now)}
            <span className="l2">since {formatDate(f.firstSeen)}</span>
          </>
        )}
      </Cell>
    </tr>
  );
}

function SearchBox({
  value,
  onSearch,
}: {
  value: string;
  onSearch: (q: string) => void;
}) {
  const [text, setText] = useState(value);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <input
      type="search"
      className="search"
      aria-label="Search findings"
      placeholder="Search CVE, GHSA, product or text"
      value={text}
      onChange={(e) => {
        const next = e.target.value;
        setText(next);
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(
          () => onSearch(next.trim()),
          searchDelayMs,
        );
      }}
    />
  );
}

export function FindingsPage({
  query,
  overview,
}: {
  query: URLSearchParams;
  overview: ApiState<Overview>;
}) {
  usePageTitle("Findings");
  const params = paramsFrom(query);
  const { level, product, q, resolved } = params;
  const state = useApi(
    () => getFindings(params),
    [level, product, q, resolved],
  );
  const clock = useNow();
  const products = overview.data?.products ?? [];
  const byId = new Map(products.map((p) => [p.id, p]));
  const set = (patch: Partial<FindingParams>) =>
    navigate(findingsUrl({ ...params, ...patch }), { replace: true });
  const filtered = !!(level || product || q);
  const chips: { label: string; value: Level | undefined }[] = [
    { label: "All", value: undefined },
    ...levels.map((lv) => ({ label: levelLabel[lv], value: lv })),
  ];

  return (
    <>
      <div className="filters" role="group" aria-label="Filters">
        {chips.map((c) => (
          <button
            key={c.label}
            type="button"
            className={`pill plain chip${level === c.value ? " sel" : ""}`}
            aria-pressed={level === c.value}
            onClick={() => set({ level: c.value })}
          >
            {c.value && (
              <span className={`sw sw-${c.value}`} aria-hidden="true" />
            )}
            {c.label}
            {c.value && overview.data && (
              <span className="text-muted">
                {overview.data.counts[c.value]}
              </span>
            )}
          </button>
        ))}
        <select
          className="select"
          aria-label="Product"
          value={product ?? ""}
          onChange={(e) => set({ product: e.target.value || undefined })}
        >
          <option value="">All products</option>
          {products.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
        <label className="pill plain chip toggle">
          <input
            type="checkbox"
            checked={resolved}
            onChange={(e) => set({ resolved: e.target.checked })}
          />
          Show resolved
        </label>
        <SearchBox
          value={q ?? ""}
          onSearch={(next) => set({ q: next || undefined })}
        />
      </div>

      {state.error && (
        <ErrorNote
          error={state.error}
          onRetry={state.reload}
          stale={!!state.data}
        />
      )}

      <div className="panel">
        <table className="t t-cards">
          <thead>
            <tr>
              <th>Action</th>
              <th>Finding</th>
              <th>Product</th>
              <th>Signals</th>
              <th>Attack needs</th>
              <th className="num">EPSS</th>
              <th>Upgrade</th>
              <th>Open for</th>
            </tr>
          </thead>
          <tbody>
            {state.data ? (
              state.data.findings.map((f) => (
                <FindingRowView
                  key={f.id}
                  f={f}
                  now={clock}
                  product={
                    byId.get(f.productId) ?? {
                      id: f.productId,
                      name: f.productName,
                      kind: "",
                      icon: "",
                    }
                  }
                />
              ))
            ) : (
              <SkeletonRows cols={8} rows={6} />
            )}
          </tbody>
        </table>
        {state.data && state.data.findings.length === 0 && (
          <Empty>
            {filtered
              ? "No findings match these filters."
              : `Nothing open. Radar is watching ${products.length} products.`}
          </Empty>
        )}
      </div>
    </>
  );
}

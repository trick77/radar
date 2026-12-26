// Findings: every open finding and every listing of an own address, filtered by
// type, action, product and text; the filters live in the URL query.
import { useEffect, useRef, useState } from "react";

import { getFindings } from "../api/client";
import type { Action, FindingParams, Overview } from "../api/types";
import { ErrorNote } from "../components/ErrorNote";
import { Swatch } from "../components/Exposure";
import { FindingsTable } from "../components/FindingsTable";
import { actions, isAction, levelLabel } from "../components/LevelBadge";
import { useApi, type ApiState } from "../data";
import { navigate, usePageTitle } from "../router";
import { beingChecked } from "./Software";

export { epssText } from "../components/FindingsTable";

export const searchDelayMs = 250;

const types: { label: string; value: FindingParams["type"] }[] = [
  { label: "All", value: undefined },
  { label: "Vulnerability", value: "vulnerability" },
  { label: "Listing", value: "listing" },
];

export function paramsFrom(query: URLSearchParams): FindingParams {
  const level = query.get("level");
  const type = query.get("type");
  return {
    type: type === "vulnerability" || type === "listing" ? type : undefined,
    level: isAction(level) ? level : undefined,
    product: query.get("product") || undefined,
    q: query.get("q") || undefined,
    resolved: query.get("resolved") === "1",
  };
}

// findingsUrl is the page's URL for params, unset ones left out.
export function findingsUrl(p: FindingParams): string {
  const q = new URLSearchParams();
  if (p.type) q.set("type", p.type);
  if (p.level) q.set("level", p.level);
  if (p.product) q.set("product", p.product);
  if (p.q) q.set("q", p.q);
  if (p.resolved) q.set("resolved", "1");
  const s = q.toString();
  return s ? `/findings?${s}` : "/findings";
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
      placeholder="Search CVE, GHSA, product, address, feed or text"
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
  const { type, level, product, q, resolved } = params;
  const state = useApi(
    () => getFindings(params),
    [type, level, product, q, resolved],
  );
  // The last answer stays up while the next one loads: rows of the other type
  // go at once, and nothing left of it is no empty result yet.
  const all = state.data;
  const findings = type === "listing" ? [] : (all?.findings ?? []);
  const listings = type === "vulnerability" ? [] : (all?.listings ?? []);
  const waiting =
    !all ||
    (state.loading &&
      findings.length + listings.length === 0 &&
      all.findings.length + (all.listings?.length ?? 0) > 0);
  const products = overview.data?.products ?? [];
  const byId = new Map(products.map((p) => [p.id, p]));
  const set = (patch: Partial<FindingParams>) =>
    navigate(findingsUrl({ ...params, ...patch }), { replace: true });
  const filtered = !!(type || level || product || q);
  const chips: { label: string; value: Action | undefined }[] = [
    { label: "All", value: undefined },
    ...actions.map((lv) => ({ label: levelLabel[lv], value: lv })),
  ];

  return (
    <>
      <h1 className="sr-only">Findings</h1>
      <div className="filters" role="group" aria-label="Filters">
        <span className="flabel">Type</span>
        <div className="contents" role="group" aria-label="Type">
          {types.map((t) => (
            <button
              key={t.label}
              type="button"
              className={`chip${type === t.value ? " sel" : ""}`}
              aria-pressed={type === t.value}
              onClick={() => set({ type: t.value })}
            >
              {t.label}
            </button>
          ))}
        </div>
        <span className="flabel">Level</span>
        <div className="contents" role="group" aria-label="Level">
          {chips.map((c) => (
            <button
              key={c.label}
              type="button"
              className={`chip${level === c.value ? " sel" : ""}`}
              aria-pressed={level === c.value}
              onClick={() => set({ level: c.value })}
            >
              {c.value && <Swatch action={c.value} />}
              {c.label}
              {c.value && overview.data && (
                <span className="text-muted">
                  {overview.data.counts[c.value]}
                </span>
              )}
            </button>
          ))}
        </div>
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
        <label className="chip toggle">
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

      <FindingsTable
        findings={waiting ? undefined : findings}
        listings={listings}
        products={byId}
        empty={
          filtered
            ? "No findings match these filters."
            : products.some(beingChecked)
              ? "Nothing found yet, a running version is still being checked."
              : `Nothing open. Radar is watching ${products.length} products.`
        }
      />
    </>
  );
}

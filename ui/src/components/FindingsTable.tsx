// Findings as a table: action, finding, product, signals, attack needs, EPSS,
// upgrade, open for. On a phone each row turns into a card.
import type { ReactNode } from "react";

import type { FindingRow } from "../api/types";
import { Link, sep } from "../router";
import { clip, rowClick } from "../pages/Overview";
import { Cell } from "./Cell";
import { Empty, SkeletonRows } from "./Empty";
import { findingAction, LevelBadge } from "./LevelBadge";
import { ProductIcon } from "./ProductIcon";
import { age, formatDate, useNow } from "./RelTime";
import { SignalChips } from "./SignalChips";
import { UpgradeCell } from "./Upgrade";

const nbsp = String.fromCharCode(0xa0);

// epssUrgent is the EPSS score from which the hub calls a finding urgent.
export const epssUrgent = 0.5;

export function epssText(epss: number | null): string {
  return epss === null ? "—" : `${(epss * 100).toFixed(1)}${nbsp}%`;
}

export type IconProduct = {
  id: string;
  name: string;
  kind: string;
  icon: string;
};

// where is the component and version a finding sits in, "" when that is the
// product itself at its running version.
function where(f: FindingRow): string {
  return f.component !== f.productId || f.version !== f.running
    ? `${f.component} ${f.version}`
    : "";
}

function FindingRowView({
  f,
  product,
  showProduct,
  now,
}: {
  f: FindingRow;
  product: IconProduct;
  showProduct: boolean;
  now: number;
}) {
  const to = `/v/${encodeURIComponent(f.vulnId)}`;
  const inside = where(f);
  const quiet = f.muted || f.resolvedAt !== null;
  return (
    <tr className={`go${quiet ? " quiet" : ""}`} onClick={rowClick(to)}>
      <Cell label="Action">
        <LevelBadge level={findingAction(f)} />
      </Cell>
      <Cell className="cell-head cell-wide">
        <Link to={to} title={f.summary}>
          {clip(f.summary || f.vulnId)}
        </Link>
        <span className="l2 code">
          {f.vulnId}
          {!showProduct && inside && (
            <>
              {sep}
              {inside}
              {f.version !== f.running && ` in ${f.running}`}
            </>
          )}
        </span>
      </Cell>
      {showProduct && (
        <Cell label="Product">
          <div className="prod">
            <ProductIcon product={product} size="sm" />
            <div className="min-w-0">
              <span className="pname">{f.productName}</span>
              {inside && (
                <span className="l2 whitespace-nowrap">
                  {f.component} <span className="code">{f.version}</span>
                </span>
              )}
            </div>
          </div>
        </Cell>
      )}
      <Cell label="Signals">
        <SignalChips finding={f} />
      </Cell>
      <Cell label="Attacker needs" className="atk text-muted">
        {f.needs || <span className="text-faint">{"—"}</span>}
      </Cell>
      <Cell label="EPSS" className="num text-muted whitespace-nowrap">
        {epssText(f.signals.epss)}
        {f.signals.epss !== null && (
          <span
            className={
              f.signals.epss >= epssUrgent ? "gauge gauge-hot" : "gauge"
            }
            aria-hidden="true"
          >
            <i style={{ width: `${f.signals.epss * 100}%` }} />
          </span>
        )}
      </Cell>
      <Cell label="Upgrade to" className="ver">
        <UpgradeCell f={f} />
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

export function FindingsTable({
  findings,
  products,
  showProduct = true,
  empty,
  skeletonRows = 6,
}: {
  // findings is undefined until the first answer: skeleton rows stand in.
  findings: FindingRow[] | undefined;
  products?: Map<string, IconProduct>;
  showProduct?: boolean;
  empty: ReactNode;
  skeletonRows?: number;
}) {
  const now = useNow();
  const cols = showProduct ? 8 : 7;
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Action</th>
            <th>Finding</th>
            {showProduct && <th>Product</th>}
            <th>Signals</th>
            <th>Attacker needs</th>
            <th className="num">EPSS</th>
            <th>Upgrade to</th>
            <th>Open for</th>
          </tr>
        </thead>
        <tbody>
          {findings ? (
            findings.map((f) => (
              <FindingRowView
                key={f.id}
                f={f}
                now={now}
                showProduct={showProduct}
                product={
                  products?.get(f.productId) ?? {
                    id: f.productId,
                    name: f.productName,
                    kind: "",
                    icon: "",
                  }
                }
              />
            ))
          ) : (
            <SkeletonRows cols={cols} rows={skeletonRows} />
          )}
        </tbody>
      </table>
      {findings && findings.length === 0 && <Empty>{empty}</Empty>}
    </div>
  );
}

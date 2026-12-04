// A vuln's history, oldest first: each event with its local time and a word
// for its kind.
import type { TimelineRow } from "../api/types";
import { Empty } from "./Empty";
import { formatDateTime } from "./RelTime";

const kindLabel: Record<string, string> = {
  published: "published",
  source: "source",
  kev: "KEV",
  found: "found",
  resolved: "resolved",
  alert: "push",
  muted: "muted",
};

const kindClass: Record<string, string> = {
  kev: "kind-kev",
  found: "kind-new",
  alert: "kind-new",
  resolved: "kind-ok",
};

export function Timeline({ rows }: { rows: TimelineRow[] }) {
  if (rows.length === 0) return <Empty>No events yet.</Empty>;
  return (
    <ul className="tl">
      {rows.map((r, i) => (
        <li key={`${r.at}-${i}`}>
          <time dateTime={r.at}>{formatDateTime(r.at)}</time>
          <span className={`kind ${kindClass[r.kind] ?? ""}`}>
            {kindLabel[r.kind] ?? r.kind}
          </span>
          <span className="tl-text">{r.text}</span>
        </li>
      ))}
    </ul>
  );
}

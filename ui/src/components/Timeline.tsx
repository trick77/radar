// A vuln's history, oldest first: each event with its local time.
import type { TimelineRow } from "../api/types";
import { Empty } from "./Empty";
import { formatDateTime } from "./RelTime";

export function Timeline({ rows }: { rows: TimelineRow[] }) {
  if (rows.length === 0) return <Empty>No events yet.</Empty>;
  return (
    <ul className="tl panel rows plainlist">
      {rows.map((r, i) => (
        <li key={`${r.at}-${i}`}>
          <time dateTime={r.at}>{formatDateTime(r.at)}</time>
          <span>{r.text}</span>
        </li>
      ))}
    </ul>
  );
}

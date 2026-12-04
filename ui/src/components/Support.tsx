// Where a release line stands: supported, ending soon, end of life. Always in
// words; the warning colour only repeats them.
import type { RunningRow } from "../api/types";
import { formatDate } from "./RelTime";

type Support = Pick<RunningRow, "support" | "eol">;

export function supportLine(
  r: Support,
): { text: string; warn: boolean } | null {
  if (!r.eol) return null;
  const date = formatDate(r.eol);
  switch (r.support) {
    case "supported":
      return { text: `supported until ${date}`, warn: false };
    case "ending":
      return { text: `ends ${date}`, warn: true };
    case "eol":
      return { text: `end of life since ${date}`, warn: true };
    default:
      return null;
  }
}

// SupportText is supportLine as text, "support unknown" when there is none;
// quiet drops the warning colour of a line nobody runs that has ended.
export function SupportText({
  r,
  quiet = false,
}: {
  r: Support;
  quiet?: boolean;
}) {
  const s = supportLine(r);
  if (!s) return <span className="text-muted">support unknown</span>;
  const cls = !s.warn
    ? undefined
    : quiet && r.support === "eol"
      ? "text-muted"
      : "warn-t";
  return <span className={cls}>{s.text}</span>;
}

// Count is a number of open findings on its level's colour; zero stays quiet.
export function Count({ n, level }: { n: number; level: string }) {
  return (
    <span className={`cnt ${n === 0 ? "cnt-z" : `cnt-${level}`}`}>{n}</span>
  );
}

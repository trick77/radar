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

// supportWarning is a sentence about a running version's line whose support
// ended or soon will, "" otherwise.
export function supportWarning(r: Support & { line: string }): string {
  if (!r.eol || (r.support !== "eol" && r.support !== "ending")) return "";
  const verb = r.support === "eol" ? "lost" : "loses";
  return `Line ${r.line} ${verb} support on ${formatDate(r.eol)}`;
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
  return n === 0 ? (
    <span className="cnt-z">0</span>
  ) : (
    <span className={`do do-${level}`}>{n}</span>
  );
}

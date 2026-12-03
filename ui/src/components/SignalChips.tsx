// A finding's signals as chips: each one a word, the colour only repeats it.
import type { FindingRow, Severity } from "../api/types";

const severityClass: Record<Severity, string> = {
  critical: "pill-crit",
  high: "pill-high",
  medium: "pill-med",
  low: "pill-low",
  none: "",
};

export function SeverityChip({ severity }: { severity: Severity }) {
  if (severity === "none") return null;
  return <span className={`pill ${severityClass[severity]}`}>{severity}</span>;
}

export function SignalChips({ finding }: { finding: FindingRow }) {
  const { signals } = finding;
  return (
    <span className="pills">
      {signals.kev && <span className="pill pill-kev">KEV</span>}
      {signals.exploit && <span className="pill pill-med">exploit</span>}
      <SeverityChip severity={signals.severity} />
      {finding.verdict === "unknown" && (
        <span
          className="pill pill-faint"
          title="The advisory does not say which versions are affected"
        >
          unverified
        </span>
      )}
      {finding.muted && <span className="pill pill-faint plain">muted</span>}
    </span>
  );
}

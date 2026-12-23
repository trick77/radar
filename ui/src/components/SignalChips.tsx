// A finding's signals as words; what is exploited or critical stands out.
import type { FindingRow, Severity } from "../api/types";

export function SeverityWord({ severity }: { severity: Severity }) {
  if (severity === "none") return null;
  return (
    <span className={severity === "critical" ? "pill pill-hot" : "pill"}>
      {severity}
    </span>
  );
}

export function SignalChips({ finding }: { finding: FindingRow }) {
  const { signals } = finding;
  return (
    <span className="pills">
      {signals.kev && <span className="pill pill-hot">exploited</span>}
      {signals.exploit && <span className="pill pill-hot">exploit public</span>}
      <SeverityWord severity={signals.severity} />
      {finding.verdict === "unknown" && (
        <span
          className="pill"
          title="The advisory does not say which versions are affected"
        >
          unverified
        </span>
      )}
      {finding.muted && <span className="pill">muted</span>}
    </span>
  );
}

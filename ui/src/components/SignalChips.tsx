// A finding's signals as words; what is exploited or critical stands out.
import type { FindingRow, Severity } from "../api/types";

const triggerWords: Record<string, string> = {
  compromised: "the release itself is compromised",
  kev: "exploited in the wild",
  exploit: "public exploit",
  critical: "critical severity",
  epss: "likely to be exploited",
  high: "high severity",
};

// triggerText says why a finding has its level: "exploited in the wild,
// critical severity", "" when nothing speaks for urgency.
export function triggerText(triggers: string[]): string {
  return triggers.map((t) => triggerWords[t] ?? t).join(", ");
}

// isExploit reports a trigger that tells of exploitation, not of severity.
export const isExploit = (trigger: string) =>
  ["compromised", "kev", "exploit"].includes(trigger);

export function SeverityWord({ severity }: { severity: Severity }) {
  if (severity === "none") return null;
  return (
    <span className={severity === "critical" ? "pill pill-hot" : "pill"}>
      {severity}
    </span>
  );
}

// Unverified is said of a finding whose verdict is unknown.
export function Unverified() {
  return (
    <span title="The advisory does not say which versions are affected">
      unverified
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
        <span className="pill">
          <Unverified />
        </span>
      )}
      {finding.muted && <span className="pill">muted</span>}
    </span>
  );
}

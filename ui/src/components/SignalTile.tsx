// One signal of a vuln as a tile: its name, its value in words, a line of
// context. The tone only repeats what the value says.
import type { ReactNode } from "react";

export type Tone = "bad" | "warn" | "ok" | "";

export function SignalTile({
  label,
  value,
  tone = "",
  children,
}: {
  label: string;
  value: ReactNode;
  tone?: Tone;
  children?: ReactNode;
}) {
  return (
    <div className="sig-tile">
      <div className="k">{label}</div>
      <div className={`v${tone ? ` tone-${tone}` : ""}`}>{value}</div>
      {children && <div className="s">{children}</div>}
    </div>
  );
}

// The way from the running version to the fix, drawn large: red is affected,
// the white dot is what runs, the green line the release to go to. The marks
// sit at fixed places: only their order means something.
import type { FindingRow } from "../api/types";
import { findingAction } from "./LevelBadge";
import { noFixWords, upgradeFor } from "./Upgrade";

const youAt = 22;
const fixAt = 74;

export function FixTrack({ f, named }: { f: FindingRow; named: boolean }) {
  const waiting = findingAction(f) === "nofix";
  // A fix on an older line, or none at all, is no mark ahead of the version.
  const ahead =
    f.fixedIn !== "" && !(waiting && f.nofixReason === "older-line");
  const target = waiting
    ? (f.nofixReason === "noimage" && f.nofixRelease) || f.fixedIn
    : upgradeFor(f.fixedIn, f.cleanIn, f.fixKnown).target;
  const words = noFixWords(f.nofixReason, f.fixedIn, f.nofixRelease);
  let fixText = "first fixed";
  if (waiting) fixText = words.text;
  else if (target !== f.fixedIn) fixText = "fixed, nothing else known";
  const hit = f.verdict === "affected" ? "affected" : "possibly affected";
  const label = `${f.component} ${f.version}, which you run, is ${hit}; ${
    ahead ? `${target}: ${fixText}` : words.sub
  }`;
  return (
    <div className="track">
      {named && (
        <div className="track-name">
          {f.productName}
          {f.component !== f.productId && (
            <span className="text-muted">, {f.component}</span>
          )}
        </div>
      )}
      <div role="img" aria-label={label}>
        <div className="track-bar">
          <span
            className="track-hit"
            style={{ width: ahead && !waiting ? `${fixAt}%` : "100%" }}
          />
          <span className="track-you" style={{ left: `${youAt}%` }} />
          {ahead && (
            <span
              className={waiting ? "track-pre" : "track-fix"}
              style={{ left: `${fixAt}%` }}
            />
          )}
        </div>
        <div className="track-marks">
          <div className="track-mark" style={{ left: `${youAt}%` }}>
            <span className="ver">{f.version}</span>
            <span className="l2">you run this</span>
          </div>
          {ahead && (
            <div
              className={`track-mark ${waiting ? "mark-pre" : "mark-fix"}`}
              style={{ left: `${fixAt}%` }}
            >
              <span className="ver">{target}</span>
              <span className="l2">{fixText}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

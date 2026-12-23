// The way from the running version to the fix, drawn large: red is affected,
// the white dot is what runs, the green line the release to go to. The marks
// sit at fixed places: only their order means something.
import type { FindingRow } from "../api/types";
import { isWaiting, nofixReason, noFixWords, upgradeFor } from "./Upgrade";

const youAt = 22;
const fixAt = 74;

export function FixTrack({ f, named }: { f: FindingRow; named: boolean }) {
  const waiting = isWaiting(f);
  const reason = nofixReason(f);
  // A fix on an older line, or none at all, is no mark ahead of the version.
  const ahead = f.fixedIn !== "" && reason !== "older-line";
  const words = noFixWords(reason, f.fixedIn, f.nofixRelease);
  const up = upgradeFor(f.fixedIn, f.cleanIn, f.fixKnown, f.fixRelease);
  const target = waiting
    ? (reason === "noimage" && f.nofixRelease) || f.fixedIn
    : up.target;
  let fixText = "first fixed";
  if (waiting) fixText = words.text;
  else if (up.note && target !== f.fixedIn)
    fixText = "fixed, nothing else known";
  const hit = f.verdict === "affected" ? "affected" : "possibly affected";
  const label = `${f.component} ${f.version}, which you run, is ${hit}; ${
    ahead ? `${target}: ${fixText}` : words.sub
  }`;
  let mark = "mark-fix";
  if (waiting || !ahead) mark = "mark-pre";
  return (
    <div className="track">
      {named && (
        <div className="track-name">
          <span className="pname">{f.productName}</span>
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
          <div className={`track-mark ${mark}`} style={{ left: `${fixAt}%` }}>
            {ahead && <span className="ver">{target}</span>}
            <span className="l2">{ahead ? fixText : words.sub}</span>
          </div>
        </div>
      </div>
    </div>
  );
}

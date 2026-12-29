// Where a finding stands, in three labelled facts: what runs, that it is
// affected, and the release that fixes it. Only a stable fix ahead is drawn as
// a ray as well, each part of it carrying its own words; its marks sit at
// fixed places, only their order means something.
import type { FindingRow, NofixReason } from "../api/types";
import { isWaiting, nofixReason, noFixWords, upgradeFor } from "./Upgrade";

const fixAt = 62;

// alsoHit is what else is affected beside the running version, as far as the
// fix tells.
function alsoHit(stable: boolean, reason: NofixReason | undefined): string {
  if (stable) return "and every release between it and the fix";
  if (reason === "noimage") return "and every image there is so far";
  if (reason === "prerelease") return "and every stable release after it";
  if (reason === "older-line") return "and every release of this line";
  return "and every release after it so far";
}

// running are the product versions the fact stands for, when findings that
// differ only in that were merged into f; f's own otherwise.
export function FixFacts({
  f,
  named,
  running = [f.running],
}: {
  f: FindingRow;
  named: boolean;
  running?: string[];
}) {
  const reason = nofixReason(f);
  // A fix that is no upgrade target (a prerelease, an older line, no image)
  // is said in words, never drawn ahead of the version.
  const stable = f.fixedIn !== "" && !isWaiting(f) && reason !== "older-line";
  const words = noFixWords(reason, f.fixedIn, f.nofixRelease);
  const up = upgradeFor(f.fixedIn, f.cleanIn, f.fixKnown, f.fixRelease);
  const fixNote =
    up.note && up.target !== f.fixedIn
      ? "fixed, nothing else known"
      : "first fixed";
  const part = f.component !== f.productId && f.version !== f.running;
  // A fix the advisory names but no release is known to carry is still named.
  const waitNote =
    f.fixedIn && (reason ?? "unknown") === "unknown"
      ? `the advisory names ${f.fixedIn}, no release with it known`
      : words.sub;
  return (
    <div className="fixfacts">
      {named && (
        <div className="fixfacts-name">
          <span className="pname">{f.productName}</span>
          {f.component !== f.productId && (
            <span className="text-muted">, {f.component}</span>
          )}
        </div>
      )}
      <dl>
        <div>
          <dt>You run</dt>
          <dd className="ver">{f.version}</dd>
          <dd className="l2">
            {part ? (
              <>
                {f.component} in {f.productName}{" "}
                <span className="ver">{running.join(", ")}</span>
              </>
            ) : (
              f.productName
            )}
          </dd>
        </div>
        <div>
          <dt>Affected</dt>
          <dd className="fixfacts-hit">
            {f.verdict === "affected"
              ? "your version"
              : "possibly your version"}
          </dd>
          <dd className="l2">{alsoHit(stable, reason)}</dd>
        </div>
        <div>
          <dt>Fixed in</dt>
          {stable ? (
            <dd className="ver fix">{up.target}</dd>
          ) : (
            <dd>{words.text}</dd>
          )}
          <dd className="l2">{stable ? fixNote : waitNote}</dd>
        </div>
      </dl>
      {stable && (
        <div
          className="ray"
          aria-hidden="true"
          style={{ gridTemplateColumns: `${fixAt}% minmax(0, 1fr)` }}
        >
          <span className="ray-hit">affected versions</span>
          <span className="ray-ok">fixed versions</span>
          <span className="ray-mark ray-you">
            you run this
            <span className="ver">{f.version}</span>
          </span>
          <span className="ray-mark">
            {fixNote}
            <span className="ver">{up.target}</span>
          </span>
        </div>
      )}
    </div>
  );
}

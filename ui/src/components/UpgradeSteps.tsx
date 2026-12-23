// What each upgrade leaves open: the running version and the releases worth
// going to, each with a block per finding it would still have.
import type {
  Action,
  FindingRow,
  LineRow,
  ProductRow,
  RunningRow,
  VersionRow,
  VulnRef,
} from "../api/types";
import { actions, findingAction } from "./LevelBadge";
import { ReplaceRunning } from "./SetRunning";
import { supportLine } from "./Support";
import { compareVersions } from "./VersionBar";

// A block is a finding that stays open, or one the step may or may not close:
// a library's, or one the version's advisory data does not settle.
export type Block = Action | "unsure";

export type Step = {
  version: string;
  role: "running" | "in-line" | "pick" | "latest";
  // blocks is null when the version was not checked.
  blocks: Block[] | null;
  // libraries counts the unsure blocks that belong to a library; added the
  // findings the running version does not have.
  libraries: number;
  added: number;
  complete: boolean;
  line?: LineRow;
};

const blockOrder: Block[] = [...actions, "unsure"];
const sortBlocks = (bs: Block[]) =>
  bs.sort((a, b) => blockOrder.indexOf(a) - blockOrder.indexOf(b));

// stepsFor is the ladder of one running version, lowest version first; empty
// when there is nothing to go to or no candidate was checked.
export function stepsFor({
  r,
  self,
  findings,
  versions,
  vulns,
  lines,
}: {
  r: RunningRow;
  // self is the name of the component the versions belong to.
  self: string;
  findings: FindingRow[];
  versions: VersionRow[];
  vulns: Record<string, VulnRef>;
  lines: LineRow[];
}): Step[] {
  const mine = findings.filter(
    (f) => f.running === r.version && f.resolvedAt === null,
  );
  if (mine.length === 0) return [];
  const byId = new Map(
    mine.filter((f) => f.component === self).map((f) => [f.vulnId, f]),
  );
  const libraries = mine.filter((f) => f.component !== self).length;

  const roles = new Map<string, Step["role"]>();
  // The later entry wins: the one to pick over the newest over the line's.
  if (r.latestInLine) roles.set(r.latestInLine, "in-line");
  if (r.latest) roles.set(r.latest, "latest");
  if (r.upgrade?.version) roles.set(r.upgrade.version, "pick");
  const targets = [...roles]
    .filter(([v]) => compareVersions(v, r.version) > 0)
    .sort(([a], [b]) => compareVersions(a, b))
    .map(([version, role]): Step => {
      const row = versions.find((v) => v.version === version);
      const line = lines.find((l) => l.line === row?.line);
      const step = { version, role, libraries, line };
      if (!row?.checked)
        return { ...step, blocks: null, added: 0, complete: false };
      const left = row.affected.map((id): Block => {
        const f = byId.get(id);
        if (f) return findingAction(f);
        const severity = vulns[id]?.severity;
        return severity === "critical" || severity === "high"
          ? "soon"
          : "watch";
      });
      const unsure = row.unknown.length + libraries;
      return {
        ...step,
        blocks: sortBlocks([
          ...left,
          ...Array.from({ length: unsure }, (): Block => "unsure"),
        ]),
        added: row.affected.filter((id) => !byId.has(id)).length,
        complete: row.complete,
      };
    });
  if (!targets.some((t) => t.blocks !== null)) return [];
  return [
    {
      version: r.version,
      role: "running",
      blocks: sortBlocks(mine.map(findingAction)),
      libraries: 0,
      added: 0,
      complete: true,
      line: lines.find((l) => l.line === r.line),
    },
    ...targets,
  ];
}

// openText says what a step leaves open, in words.
export function openText(s: Step): string {
  if (s.blocks === null) return "Not checked";
  const unsure = s.blocks.filter((b) => b === "unsure").length;
  const left = s.blocks.length - unsure;
  const parts = [left === 0 ? "Nothing open" : `${left} open`];
  if (s.added > 0) parts.push(`${s.added} of them new`);
  const other = unsure - s.libraries;
  if (other > 0) parts.push(`${other} unverified`);
  if (s.libraries > 0) parts.push(`${s.libraries} in libraries not checked`);
  if (!s.complete) parts.push("not fully checked");
  return parts.join(", ");
}

const roleText: Record<Step["role"], string> = {
  running: "You run this",
  "in-line": "Newest of your line",
  pick: "The upgrade to do",
  latest: "Newest release",
};

const stackHeight = 116;
const maxBlocks = 30;

function Stack({ blocks }: { blocks: Block[] | null }) {
  const n = Math.min(blocks?.length ?? 0, maxBlocks);
  const gap = n > 8 ? 1 : 4;
  const height = Math.min(16, (stackHeight - (n - 1) * gap) / Math.max(n, 1));
  return (
    <div className="step-stack" style={{ gap }} aria-hidden="true">
      {blocks?.slice(0, n).map((b, i) => (
        <i key={i} className={`st-${b}`} style={{ height }} />
      ))}
      {blocks?.length === 0 && <i className="st-none" />}
    </div>
  );
}

export function UpgradeSteps({
  product,
  self,
  findings,
  versions,
  vulns,
  lines,
  onDone,
}: {
  product: ProductRow;
  self: string;
  findings: FindingRow[];
  versions: VersionRow[];
  vulns: Record<string, VulnRef>;
  lines: LineRow[];
  // onDone runs after a step was set as the running version.
  onDone?: () => void;
}) {
  const ladders = product.running
    .map((r) => ({
      r,
      steps: stepsFor({ r, self, findings, versions, vulns, lines }),
    }))
    .filter((l) => l.steps.length > 0);
  if (ladders.length === 0) return null;
  return (
    <>
      <h2 className="h2">
        What each upgrade leaves open <small>one block per finding</small>
      </h2>
      {ladders.map(({ r, steps }) => (
        <ul
          key={r.version}
          className="panel steps"
          aria-label={`Upgrades of ${product.name} ${r.version}`}
        >
          {steps.map((s) => {
            const support = s.line ? supportLine(s.line) : null;
            // Only the product itself was checked at another version.
            const partial =
              product.checkScope === "self" &&
              s.role !== "running" &&
              s.blocks !== null &&
              s.libraries === 0;
            const clean = s.blocks?.length === 0 && s.complete && !partial;
            return (
              <li
                key={s.version}
                className={s.role === "pick" ? "step step-pick" : "step"}
              >
                <Stack blocks={s.blocks} />
                <div className="step-head">
                  <span className="step-ver">{s.version}</span>
                  <span className={s.role === "pick" ? "do do-clear" : "do"}>
                    {roleText[s.role]}
                  </span>
                </div>
                <div className={clean ? "step-open text-safe" : "step-open"}>
                  {openText(s)}
                  {partial && ", managed libraries not checked"}
                </div>
                {support && (
                  <span className={support.warn ? "l2 warn-t" : "l2"}>
                    {support.text}
                  </span>
                )}
                {s.role !== "running" && (
                  <ReplaceRunning
                    product={product}
                    running={r}
                    to={s.version}
                    label="I run this now"
                    onDone={onDone}
                  />
                )}
              </li>
            );
          })}
        </ul>
      ))}
    </>
  );
}

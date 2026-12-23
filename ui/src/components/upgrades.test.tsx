import { render, screen } from "@testing-library/react";

import type { ExposureRow, LineRow, VersionRow } from "../api/types";
import {
  bazarrFinding,
  finding,
  hoursAgo,
  product,
  running,
} from "../test/fixtures";
import { ExposureBars, maxOpenBars, months, position } from "./Exposure";
import { FixTrack } from "./FixTrack";
import { openText, stepsFor, UpgradeSteps } from "./UpgradeSteps";

const now = Date.now();

test("position holds to the ends of the axis", () => {
  const week = 7 * 24 * 3_600_000;
  expect(position(now, now)).toBe(100);
  expect(position(now - 13 * week, now)).toBe(50);
  expect(position(now - 100 * week, now)).toBe(0);
});

test("months are the first days in the last half year", () => {
  const at = new Date(2026, 1, 10).getTime();
  expect(months(at).map((m) => m.name)).toEqual([
    "Sep",
    "Oct",
    "Nov",
    "Dec",
    "Jan",
    "Feb",
  ]);
});

test("ExposureBars caps the open bars and says how many are left", () => {
  const row = (i: number): ExposureRow => ({
    vulnId: `CVE-${i}`,
    action: "watch",
    from: hoursAgo(24 * i + 12),
    to: null,
  });
  const { container } = render(
    <ExposureBars
      rows={Array.from({ length: maxOpenBars + 3 }, (_, i) => row(i + 1))}
      name="radar"
      now={now}
    />,
  );
  expect(container.querySelectorAll(".xbar-watch")).toHaveLength(maxOpenBars);
  expect(screen.getByText("3 more open")).toBeInTheDocument();
  expect(screen.getByRole("img")).toHaveAccessibleName(
    "radar: 15 open findings, the most urgent open for 1 day",
  );
});

const version = (over: Partial<VersionRow>): VersionRow => ({
  version: "",
  line: "8.3",
  published: null,
  running: false,
  hosts: 0,
  latest: false,
  latestInLine: false,
  checked: true,
  complete: true,
  affected: [],
  unknown: [],
  ...over,
});

const line: LineRow = {
  line: "8.3",
  latest: "8.3.37",
  eol: "2027-12-31T12:00:00Z",
  support: "supported",
  lts: false,
  running: true,
};

const r = running({
  latestInLine: "8.3.37",
  latest: "8.6.0",
  upgrade: { version: "8.3.37", closes: 1, open: 3, components: ["lib"] },
});

const args = {
  r,
  self: "php",
  findings: [
    finding({ vulnId: "A" }),
    finding({ vulnId: "B", action: "watch" }),
    finding({ vulnId: "C", component: "lib", version: "1.0" }),
    finding({ vulnId: "D", resolvedAt: hoursAgo(1) }),
    finding({ vulnId: "E", running: "8.1.2" }),
  ],
  versions: [
    version({ version: "8.3.37", affected: ["B", "N"], unknown: ["A", "X"] }),
    version({ version: "8.6.0", line: "8.6", complete: false }),
  ],
  vulns: { N: { id: "N", summary: "", severity: "high" as const } },
  lines: [line],
};

test("stepsFor: what each release leaves open", () => {
  const [you, pick, latest] = stepsFor(args);
  // Only the open findings of this running version count.
  expect(you).toMatchObject({
    version: "8.3.30",
    role: "running",
    blocks: ["now", "now", "watch"],
  });
  // B stays, N is new, A is unverified, the library's is not checked.
  expect(pick).toMatchObject({
    version: "8.3.37",
    role: "pick",
    blocks: ["soon", "watch", "unsure", "unsure"],
    added: 1,
    libraries: 1,
  });
  expect(openText(pick)).toBe(
    "2 open, 1 of them new, 1 unverified, 1 in libraries not checked",
  );
  expect(latest.role).toBe("latest");
  expect(openText(latest)).toBe(
    "Nothing open, 1 in libraries not checked, not fully checked",
  );
});

test("stepsFor: nothing to climb without findings or checked releases", () => {
  expect(stepsFor({ ...args, findings: [] })).toEqual([]);
  expect(stepsFor({ ...args, versions: [] })).toEqual([]);
  const one = stepsFor({ ...args, versions: [args.versions[0]] });
  expect(openText(one[2])).toBe("Not checked");
});

test("UpgradeSteps marks the upgrade to do, green when it closes all", () => {
  render(
    <UpgradeSteps
      {...args}
      product={product({ running: [r] })}
      findings={[args.findings[0]]}
      versions={[version({ version: "8.3.37" })]}
    />,
  );
  const items = screen.getAllByRole("listitem");
  expect(items[1]).toHaveClass("step-pick");
  expect(items[1]).toHaveTextContent(
    "8.3.37Nothing openThe upgrade to do, supported until 31.12.2027",
  );
  expect(screen.getByText("Nothing open")).toHaveClass("text-safe");
});

test("FixTrack marks a fix ahead, never one on an older line", () => {
  const { container, rerender } = render(<FixTrack f={finding()} named />);
  expect(container.querySelector(".track-fix")).not.toBeNull();
  expect(screen.getByText("PHP")).toBeInTheDocument();
  rerender(<FixTrack f={bazarrFinding()} named={false} />);
  expect(container.querySelector(".track-fix")).toBeNull();
  expect(container.querySelector(".track-pre")).not.toBeNull();
  rerender(
    <FixTrack
      f={bazarrFinding({ fixedIn: "1.5.9", nofixReason: "older-line" })}
      named={false}
    />,
  );
  expect(container.querySelector(".track-pre")).toBeNull();
  expect(screen.getByRole("img")).toHaveAccessibleName(
    "bazarr 1.6.2, which you run, is affected; fixed only in 1.5.9, an older line",
  );
});

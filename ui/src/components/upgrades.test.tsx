import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { setRunning } from "../api/client";
import type {
  ExposureRow,
  FindingRow,
  LineRow,
  ProductDetail,
  VersionRow,
} from "../api/types";
import {
  bazarrFinding,
  finding,
  hoursAgo,
  product,
  running,
  upgrade,
} from "../test/fixtures";
import { ExposureBars, maxOpenBars, months, position } from "./Exposure";
import { FixFacts } from "./FixFacts";
import { nofixReason, UpgradeCell } from "./Upgrade";
import { openText, stepsFor, UpgradeSteps } from "./UpgradeSteps";

vi.mock("../api/client", () => ({ setRunning: vi.fn() }));

const setRunningMock = vi.mocked(setRunning);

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
    muted: false,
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
  upgrade: upgrade({ open: 3, components: ["lib"] }),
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
  // B stays, N is new, A and X are unverified, the library's is not checked.
  expect(pick).toMatchObject({
    version: "8.3.37",
    role: "pick",
    blocks: ["soon", "watch", "unsure", "unsure", "unsure"],
    added: 1,
    libraries: 1,
  });
  expect(openText(pick)).toBe(
    "2 open, 1 of them new, 2 unverified, 1 in libraries not checked",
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
    "8.3.37The upgrade to doNothing opensupported until 31.12.2027",
  );
  expect(screen.getByText("Nothing open")).toHaveClass("text-safe");
});

test("UpgradeSteps: each release but the running one can be set", async () => {
  setRunningMock.mockResolvedValue({} as ProductDetail);
  const onDone = vi.fn();
  render(
    <UpgradeSteps
      {...args}
      product={product({ running: [r] })}
      onDone={onDone}
    />,
  );
  const steps = screen.getAllByRole("listitem").map((li) => within(li));
  const label = { name: "I run this now" };
  expect(steps.map((s) => s.queryAllByRole("button", label).length)).toEqual([
    0, 1, 1,
  ]);
  fireEvent.click(steps[2].getByRole("button", label));
  expect(
    steps[2].getByText("Now running 8.6.0 instead of 8.3.30?"),
  ).toBeInTheDocument();
  expect(setRunningMock).not.toHaveBeenCalled();
  fireEvent.click(steps[2].getByRole("button", { name: "Yes" }));
  await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1));
  expect(setRunningMock.mock.calls).toEqual([["php", "8.3.30", "8.6.0"]]);
});

test("UpgradeSteps: no green while managed libraries are unchecked", () => {
  render(
    <UpgradeSteps
      {...args}
      product={product({ running: [r], checkScope: "self" })}
      findings={[args.findings[0]]}
      versions={[version({ version: "8.3.37" })]}
    />,
  );
  expect(
    screen.getByText("Nothing open, managed libraries not checked"),
  ).not.toHaveClass("text-safe");
});

test("UpgradeCell: green only for a target without known vulnerabilities", () => {
  const cell = (over: Partial<FindingRow>) => {
    const f = finding({ version: "1.0", fixedIn: "1.1", ...over });
    const { container } = render(<UpgradeCell f={f} />);
    return container.querySelector(".fix")?.textContent;
  };
  expect(cell({ fixKnown: 0 })).toBe("1.1");
  expect(cell({ fixKnown: 2, cleanIn: "1.2" })).toBe("1.2");
  expect(cell({ fixKnown: 2, cleanIn: "" })).toBeUndefined();
  expect(cell({ fixKnown: 2, cleanIn: "", fixRelease: "1.2" })).toBeUndefined();
  expect(cell({ fixKnown: null })).toBe("1.1");
});

test("nofixReason leaves versions with letters to the hub", () => {
  const f = (version: string, fixedIn: string) =>
    nofixReason(finding({ component: "lib", version, fixedIn }));
  expect(f("3.0.0", "3.0.0.SP1")).toBeUndefined();
  expect(f("1.1.1", "1.1.1k")).toBeUndefined();
  expect(f("2.5.1", "2.4.9")).toBe("older-line");
});

test.each<[string, Partial<FindingRow>, string, string]>([
  // The advisory names a beta; the release that carries the fix is 8.3.36.
  [
    "the release over the advisory's version",
    { fixedIn: "8.3.36-beta.1", fixRelease: "8.3.36" },
    "and every release between it and the fix",
    "8.3.36first fixed",
  ],
  [
    "no known fix",
    { fixedIn: "" },
    "and every release after it so far",
    "no fix yetno release with the fix known",
  ],
  // The advisory's version is named also where no release carries it yet.
  [
    "a fix no release is known for",
    { action: "nofix", fixedIn: "8.3.40", nofixReason: "unknown" },
    "and every release after it so far",
    "no fix yetthe advisory names 8.3.40, no release with it known",
  ],
  // Never a downgrade, also where the hub names no reason.
  [
    "a version below the running one",
    { action: "watch", fixedIn: "8.2.9" },
    "and every release of this line",
    "no fix for this linefixed only in 8.2.9, an older line",
  ],
  [
    "a watch finding fixed in a prerelease",
    { action: "watch", fixedIn: "8.4.0-rc1", nofixReason: "prerelease" },
    "and every stable release after it",
    "no stable fix yetonly in prerelease 8.4.0-rc1",
  ],
])("FixFacts: %s", (name, over, also, fixed) => {
  const { container } = render(<FixFacts f={finding(over)} named={false} />);
  expect(container.querySelector("dl")).toHaveTextContent(
    `You run8.3.30PHPAffectedyour version${also}Fixed in${fixed}`,
  );
  // Only a stable fix is named as the version to go to.
  expect(container.querySelectorAll(".fix")).toHaveLength(
    name.startsWith("the release") ? 1 : 0,
  );
});

test("FixFacts names a fix ahead, never one to wait for", () => {
  const { container, rerender } = render(<FixFacts f={finding()} named />);
  expect(container.querySelector(".fix")).not.toBeNull();
  expect(container.querySelector(".fixfacts-name")).toHaveTextContent("PHP");
  rerender(<FixFacts f={finding({ verdict: "unknown" })} named={false} />);
  expect(container.querySelector(".fixfacts-name")).toBeNull();
  expect(container.querySelector(".fixfacts-hit")).toHaveTextContent(
    "possibly your version",
  );
  rerender(<FixFacts f={bazarrFinding()} named={false} />);
  expect(container.querySelector(".fix")).toBeNull();
  rerender(
    <FixFacts
      f={bazarrFinding({ fixedIn: "1.5.9", nofixReason: "older-line" })}
      named={false}
    />,
  );
  expect(container.querySelector(".fix")).toBeNull();
  expect(container.querySelector("dl")).toHaveTextContent(
    "Fixed inno fix for this linefixed only in 1.5.9, an older line",
  );
});

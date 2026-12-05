import { fireEvent, render, screen, within } from "@testing-library/react";

import type { RunningRow } from "../api/types";
import { bazarrFinding, finding, overview } from "../test/fixtures";
import { Cell } from "./Cell";
import { Empty, SkeletonRows } from "./Empty";
import { ErrorNote } from "./ErrorNote";
import { Header } from "./Header";
import {
  ActionBadge,
  actions,
  countsKnown,
  findingAction,
  isAction,
  LevelBadge,
  updateOnly,
} from "./LevelBadge";
import { iconFor, ProductIcon } from "./ProductIcon";
import { SignalChips } from "./SignalChips";
import { gridStep, TrendChart } from "./TrendChart";
import { knownText, noFixWords, UpgradeCell } from "./Upgrade";

test("LevelBadge says the action in words", () => {
  render(
    <>
      <LevelBadge level="now" />
      <LevelBadge level="clear" />
    </>,
  );
  expect(screen.getByText("Patch now")).toHaveClass("do", "do-now");
  expect(screen.getByText("Nothing to do")).toBeInTheDocument();
  expect(isAction("soon")).toBe(true);
  expect(isAction("clear")).toBe(false);
  expect(isAction(null)).toBe(false);
});

test("ActionBadge says Update for a clear product behind the latest", () => {
  render(
    <>
      <div data-testid="upd">
        <ActionBadge level="clear" baselined update />
      </div>
      <div data-testid="soon">
        <ActionBadge level="soon" baselined update />
      </div>
      <div data-testid="scan">
        <ActionBadge level="clear" baselined={false} update />
      </div>
    </>,
  );
  const box = (id: string) => within(screen.getByTestId(id));
  expect(box("upd").getByText("Update")).toHaveClass("do", "do-update");
  expect(box("soon").getByText("Patch soon")).toHaveClass("do-soon");
  expect(box("scan").getByText("First scan running")).toBeInTheDocument();
  const behind = [{ behind: true }] as RunningRow[];
  const current = [{ behind: false }] as RunningRow[];
  const p = (over: Partial<Parameters<typeof updateOnly>[0]>) =>
    updateOnly({
      level: "clear",
      baselined: true,
      running: behind,
      latestCheck: null,
      ...over,
    });
  expect(p({})).toBe(true);
  expect(p({ running: current })).toBe(false);
  expect(p({ baselined: false })).toBe(false);
  expect(p({ level: "watch" })).toBe(false);
  // A latest with known vulnerabilities of its own is no update to badge.
  expect(p({ latestCheck: { affected: 0, unknown: 2, complete: true } })).toBe(
    true,
  );
  expect(p({ latestCheck: { affected: 1, unknown: 0, complete: true } })).toBe(
    false,
  );
});

test("LevelBadge carries a count above zero inside the badge", () => {
  const { container } = render(
    <>
      <LevelBadge level="soon" n={4} />
      <LevelBadge level="watch" n={0} />
      <LevelBadge level="now" />
    </>,
  );
  const badges = [...container.querySelectorAll(".do")];
  expect(badges.map((b) => b.textContent)).toEqual([
    "Patch soon 4",
    "Watch",
    "Patch now",
  ]);
  expect(badges[0].querySelector(".do-n")).toHaveTextContent(/^4$/);
  expect(container.querySelectorAll(".do-n")).toHaveLength(1);
});

test("ActionBadge says the first scan is running until it is done", () => {
  const { container } = render(
    <>
      <div data-testid="clear">
        <ActionBadge level="clear" baselined={false} />
      </div>
      <div data-testid="watch">
        <ActionBadge level="watch" baselined={false} />
      </div>
      <div data-testid="soon">
        <ActionBadge level="soon" baselined />
      </div>
    </>,
  );
  const box = (id: string) => within(screen.getByTestId(id));
  expect(box("clear").getByText("First scan running")).toHaveClass(
    "text-muted",
  );
  expect(container).not.toHaveTextContent("Nothing to do");
  // A level found in the first scan keeps its badge, with the note under it.
  expect(box("watch").getByText("Watch")).toHaveClass("do", "do-watch");
  expect(box("watch").getByText("First scan running")).toHaveClass("l2");
  expect(box("soon").getByText("Patch soon")).toHaveClass("do", "do-soon");
  expect(box("soon").queryByText("First scan running")).toBeNull();
  expect(countsKnown({ level: "clear", baselined: false })).toBe(false);
  expect(countsKnown({ level: "watch", baselined: false })).toBe(true);
  expect(countsKnown({ level: "clear", baselined: true })).toBe(true);
});

test("ProductIcon picks by icon, kind, id, then the initial", () => {
  const base = { id: "x", name: "LiteLLM", kind: "pypi", icon: "" };
  expect(iconFor({ ...base, icon: "php" })).toBeTruthy();
  expect(iconFor({ ...base, kind: "jdk" })).toBe(
    iconFor({ ...base, icon: "openjdk" }),
  );
  expect(iconFor({ ...base, id: "moodle" })).toBe(
    iconFor({ ...base, icon: "moodle" }),
  );
  expect(iconFor(base)).toBeUndefined();

  const { container } = render(
    <>
      <ProductIcon product={{ ...base, kind: "maven-boot" }} />
      <ProductIcon product={base} size="sm" />
      <ProductIcon product={{ ...base, name: " " }} />
    </>,
  );
  expect(container.querySelectorAll("img")).toHaveLength(1);
  expect(screen.getByText("L")).toHaveClass("ico-sm", "ico-letter");
  expect(screen.getByText("?")).toBeInTheDocument();
});

test("SignalChips lists each signal as a word", () => {
  const { rerender } = render(<SignalChips finding={finding()} />);
  expect(screen.getByText("KEV")).toBeInTheDocument();
  expect(screen.getByText("exploit")).toBeInTheDocument();
  expect(screen.getByText("critical")).toBeInTheDocument();
  expect(screen.queryByText("unverified")).toBeNull();

  const f = finding({ verdict: "unknown", muted: true });
  f.signals = { ...f.signals, kev: false, exploit: false, severity: "none" };
  rerender(<SignalChips finding={f} />);
  expect(screen.queryByText("KEV")).toBeNull();
  expect(screen.getByText("unverified")).toBeInTheDocument();
  expect(screen.getByText("muted")).toBeInTheDocument();
});

test("gridStep rounds up to a readable step", () => {
  expect(gridStep(0)).toBe(1);
  expect(gridStep(4)).toBe(1);
  expect(gridStep(7)).toBe(2);
  expect(gridStep(20)).toBe(5);
  expect(gridStep(244)).toBe(100);
  expect(gridStep(39)).toBe(10);
});

test("TrendChart draws stacked bars and says when history is short", () => {
  const { container, rerender } = render(
    <TrendChart points={[{ week: "2026-11-30", now: 1, soon: 2, watch: 0 }]} />,
  );
  expect(container.querySelectorAll("rect")).toHaveLength(2);
  expect(screen.getByText("History builds up from today")).toBeInTheDocument();
  expect(screen.getByText("30 Nov")).toBeInTheDocument();
  // The series are stored levels, not actions: never "patch now".
  const legend = container.querySelector(".legend")!;
  expect(legend).toHaveTextContent("urgenthighlow");
  expect(legend).not.toHaveTextContent(/patch/i);
  expect(container.querySelector("title")).toHaveTextContent(
    "Week of 2026-11-30: 1 urgent, 2 high, 0 low",
  );
  expect(screen.getByRole("img")).toHaveAccessibleName(
    "Open findings per week; week of 2026-11-30: 1 urgent, 2 high, 0 low",
  );

  rerender(
    <TrendChart
      points={[
        { week: "2026-11-23", now: 0, soon: 1, watch: 3 },
        { week: "2026-11-30", now: 1, soon: 2, watch: 3 },
      ]}
    />,
  );
  expect(container.querySelectorAll("rect")).toHaveLength(5);
  expect(screen.queryByText("History builds up from today")).toBeNull();

  rerender(<TrendChart points={[]} />);
  expect(screen.getByRole("img")).toHaveAccessibleName(
    "Open findings per week: no data yet",
  );
});

test("ErrorNote offers a retry", () => {
  const retry = vi.fn();
  render(<ErrorNote error={new Error("boom")} onRetry={retry} stale />);
  expect(screen.getByRole("alert")).toHaveTextContent("Could not load: boom");
  expect(screen.getByRole("alert")).toHaveTextContent("Showing the last data.");
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(retry).toHaveBeenCalled();
});

test("Empty, SkeletonRows and Cell", () => {
  const { container } = render(
    <>
      <Empty>Nothing here.</Empty>
      <table>
        <tbody>
          <SkeletonRows cols={3} rows={2} />
          <tr>
            <Cell label="EPSS">1 %</Cell>
          </tr>
        </tbody>
      </table>
    </>,
  );
  expect(screen.getByText("Nothing here.")).toBeInTheDocument();
  expect(container.querySelectorAll(".skeleton")).toHaveLength(6);
  expect(container.querySelector('td[data-label="EPSS"]')).toHaveTextContent(
    "1 %",
  );
});

test("Header shows nav, freshness and source health", () => {
  const o = overview();
  o.sources = [
    ...o.sources,
    { source: "nvd", lastOk: null, lastErr: null, error: "x", healthy: false },
  ];
  const { container, rerender } = render(
    <Header route={{ name: "overview" }} overview={o} />,
  );
  expect(screen.getByRole("link", { name: "Radar" })).toHaveAttribute(
    "href",
    "/",
  );
  expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  expect(screen.getByText(/updated/)).toHaveTextContent("updated 6 min ago");
  expect(screen.getByText("1 of 2 sources ok")).toBeInTheDocument();
  expect(container.querySelector(".dot-warn")).not.toBeNull();

  rerender(<Header route={{ name: "notfound" }} overview={undefined} />);
  expect(screen.queryByText(/updated/)).toBeNull();
});

test("knownText says what is known about an upgrade target", () => {
  const c = (affected: number, unknown = 0, complete = true) => ({
    affected,
    unknown,
    complete,
  });
  expect(knownText(null, "full", "PHP")).toBeNull();
  expect(knownText(c(1), "full", "PHP")).toEqual({
    text: "1 known vulnerability",
    warn: true,
  });
  expect(knownText(c(2, 1), "full", "PHP")).toEqual({
    text: "2 known vulnerabilities · 1 unverified",
    warn: true,
  });
  expect(knownText(c(2, 0, false), "full", "PHP")).toEqual({
    text: "2 known vulnerabilities so far",
    warn: true,
  });
  expect(knownText(c(3, 2), "self", "PHP")?.text).toBe(
    "3 known vulnerabilities so far · 2 unverified",
  );
  expect(knownText(c(0, 1, false), "self", "PHP")).toEqual({
    text: "not fully checked",
    warn: false,
  });
  expect(knownText(c(0), "self", "Spring Boot")).toEqual({
    text: "none known in Spring Boot itself; managed libraries not checked",
    warn: false,
  });
  expect(knownText(c(0), "full", "PHP")).toEqual({
    text: "no known vulnerabilities",
    warn: false,
  });
  expect(knownText(c(0, 2), "full", "PHP")).toEqual({
    text: "no known vulnerabilities · 2 unverified",
    warn: false,
  });
});

test("UpgradeCell names the fix and what it carries", () => {
  const cell = (over: Parameters<typeof finding>[0]) =>
    render(<UpgradeCell f={finding(over)} />).container;

  expect(cell({ fixedIn: "" })).toHaveTextContent("no fix yet");
  expect(cell({ fixKnown: null })).toHaveTextContent(/^→ 8\.3\.36$/);
  expect(cell({ fixKnown: 0, cleanIn: "8.3.36" })).toHaveTextContent(
    /^→ 8\.3\.36$/,
  );

  const clean = cell({ fixKnown: 2, cleanIn: "8.3.37" });
  expect(clean).toHaveTextContent(/^→ 8\.3\.37/);
  expect(
    within(clean).getByText(
      "8.3.36 fixes this but has 2 known vulnerabilities",
    ),
  ).toHaveClass("l2", "warn-t");

  const same = cell({ fixKnown: 1, cleanIn: "8.3.36" });
  expect(same).toHaveTextContent(/^→ 8\.3\.36/);
  expect(within(same).getByText("has 1 other known vulnerability")).toHaveClass(
    "warn-t",
  );

  const none = cell({ fixKnown: 3, cleanIn: "" });
  expect(none).toHaveTextContent(/^→ 8\.3\.36/);
  expect(
    within(none).getByText("has 3 other known vulnerabilities"),
  ).toBeInTheDocument();
});

test("UpgradeCell names a prerelease fix as no stable fix yet", () => {
  const { container } = render(<UpgradeCell f={bazarrFinding()} />);
  expect(container).toHaveTextContent("no stable fix yet · 1.6.3-beta.11");
  expect(container).not.toHaveTextContent("→");
  expect(within(container).getByText(/1\.6\.3-beta\.11/)).toHaveClass(
    "text-faint",
  );
  // Without an action the level decides, as before.
  const old = render(
    <UpgradeCell f={bazarrFinding({ action: undefined })} />,
  ).container;
  expect(old).toHaveTextContent(/^→ 1\.6\.3-beta\.11$/);
});

test("UpgradeCell names why there is no fix to patch to", () => {
  const cell = (over: Parameters<typeof bazarrFinding>[0]) =>
    render(<UpgradeCell f={bazarrFinding(over)} />).container;
  expect(
    cell({ nofixReason: "older-line", fixedIn: "1.5.9" }),
  ).toHaveTextContent(/^no fix for this line · 1\.5\.9$/);
  expect(cell({ nofixReason: "noimage", fixedIn: "1.6.4" })).toHaveTextContent(
    /^no image yet · 1\.6\.4$/,
  );
  expect(
    cell({ nofixReason: "noimage", fixedIn: "", nofixRelease: "1.6.5" }),
  ).toHaveTextContent(/^no image yet · 1\.6\.5$/);
  expect(cell({ nofixReason: "unknown", fixedIn: "" })).toHaveTextContent(
    /^no fix yet$/,
  );
  expect(cell({ nofixReason: "unknown", fixedIn: "1.7.0" })).toHaveTextContent(
    /^no fix yet · 1\.7\.0$/,
  );
  // An older hub sends no reason: unknown.
  expect(cell({ nofixReason: undefined })).toHaveTextContent(
    /^no fix yet · 1\.6\.3-beta\.11$/,
  );

  expect(noFixWords("prerelease", "2.0-rc1")).toEqual({
    text: "no stable fix yet",
    sub: "only in prerelease 2.0-rc1",
  });
  expect(noFixWords("older-line", "1.5.9")).toEqual({
    text: "no fix for this line",
    sub: "fixed only in 1.5.9, an older line",
  });
  expect(noFixWords("noimage", "1.6.4")).toEqual({
    text: "no image yet",
    sub: "fixed in 1.6.4, no image yet",
  });
  expect(noFixWords("noimage", "1.6.4", "1.6.5")).toEqual({
    text: "no image yet",
    sub: "fixed in 1.6.5, no image yet",
  });
  // The release only counts for "noimage".
  expect(noFixWords("older-line", "1.5.9", "1.6.5").sub).toBe(
    "fixed only in 1.5.9, an older line",
  );
  expect(noFixWords(undefined, "")).toEqual({
    text: "no fix yet",
    sub: "no release with the fix known",
  });
});

test("LevelBadge says no fix yet on its own colour", () => {
  render(<LevelBadge level="nofix" />);
  expect(screen.getByText("No fix yet")).toHaveClass("do", "do-nofix");
  expect(actions).toEqual(["now", "soon", "nofix", "watch"]);
  expect(countsKnown({ level: "nofix", baselined: false })).toBe(true);
  expect(findingAction(bazarrFinding())).toBe("nofix");
  expect(findingAction(bazarrFinding({ action: undefined }))).toBe("now");
  expect(isAction("nofix")).toBe(true);
});

test("Header marks Hosts on the hosts list and on a host's page", () => {
  const { rerender } = render(
    <Header route={{ name: "hosts" }} overview={undefined} />,
  );
  const hosts = screen.getByRole("link", { name: "Hosts" });
  expect(hosts).toHaveAttribute("href", "/hosts");
  expect(hosts).toHaveAttribute("aria-current", "page");
  expect(screen.getByRole("link", { name: "Overview" })).not.toHaveAttribute(
    "aria-current",
  );

  rerender(
    <Header route={{ name: "host", id: "web1" }} overview={undefined} />,
  );
  expect(screen.getByRole("link", { name: "Hosts" })).toHaveClass("on");
});

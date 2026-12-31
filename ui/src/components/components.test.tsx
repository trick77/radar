import { fireEvent, render, screen, within } from "@testing-library/react";

import type { RunningRow } from "../api/types";
import { bazarrFinding, finding } from "../test/fixtures";
import { ErrorNote } from "./ErrorNote";
import { findingAction, isAction, updateOnly } from "./LevelBadge";
import { iconFor, ProductIcon } from "./ProductIcon";
import { SignalChips } from "./SignalChips";
import { knownText, noFixWords, UpgradeCell } from "./Upgrade";

test("action rules: isAction, findingAction", () => {
  expect(isAction("nofix")).toBe(true);
  expect(isAction("clear")).toBe(false);
  expect(isAction(null)).toBe(false);
  expect(findingAction(bazarrFinding())).toBe("nofix");
  // Without an action the level decides.
  expect(findingAction(bazarrFinding({ action: undefined }))).toBe("now");
});

test.each<[string, Partial<Parameters<typeof updateOnly>[0]>, boolean]>([
  ["clear and behind", {}, true],
  ["current", { running: [{ behind: false }] as RunningRow[] }, false],
  ["before the first scan", { baselined: false }, false],
  ["with findings", { level: "watch" }, false],
  [
    "latest only unverified",
    { latestCheck: { affected: 0, unknown: 2, complete: true } },
    true,
  ],
  // A latest with known vulnerabilities of its own is no update to badge.
  [
    "latest affected",
    { latestCheck: { affected: 1, unknown: 0, complete: true } },
    false,
  ],
])("updateOnly: %s", (_, over, want) => {
  expect(
    updateOnly({
      level: "clear",
      baselined: true,
      running: [{ behind: true }] as RunningRow[],
      latestCheck: null,
      ...over,
    }),
  ).toBe(want);
});

test("ProductIcon picks by icon, kind, id, then the initial", () => {
  const base = { id: "x", name: "LiteLLM", kind: "pypi", icon: "" };
  expect(iconFor({ ...base, kind: "jdk" })).toBe(
    iconFor({ ...base, icon: "openjdk" }),
  );
  expect(iconFor({ ...base, id: "moodle" })).toBe(
    iconFor({ ...base, icon: "moodle" }),
  );
  expect(iconFor(base)).toBeUndefined();
  // An own image gets the container glyph; a watchlist icon still wins.
  expect(iconFor({ ...base, kind: "image" })).toMatch(/Container%20image/);
  expect(iconFor({ ...base, kind: "image", icon: "php" })).toBe(
    iconFor({ ...base, icon: "php" }),
  );
  render(<ProductIcon product={base} size="sm" />);
  expect(screen.getByText("L")).toHaveClass("ico-sm", "ico-letter");
});

test("SignalChips lists each signal as a word", () => {
  const { rerender } = render(<SignalChips finding={finding()} />);
  expect(screen.getByText("exploited")).toHaveClass("pill-hot");
  expect(screen.getByText("exploit public")).toHaveClass("pill-hot");
  const f = finding({ verdict: "unknown", muted: true });
  f.signals = { ...f.signals, kev: false };
  rerender(<SignalChips finding={f} />);
  expect(screen.queryByText("exploited")).toBeNull();
  expect(screen.getByText("unverified")).toBeInTheDocument();
  expect(screen.getByText("muted")).toBeInTheDocument();
});

test("ErrorNote offers a retry", () => {
  const retry = vi.fn();
  render(<ErrorNote error={new Error("boom")} onRetry={retry} stale />);
  expect(screen.getByRole("alert")).toHaveTextContent("Could not load: boom");
  expect(screen.getByRole("alert")).toHaveTextContent("Showing the last data.");
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(retry).toHaveBeenCalled();
});

test("knownText says what is known about an upgrade target", () => {
  const c = (affected: number, unknown = 0, complete = true) => ({
    affected,
    unknown,
    complete,
  });
  expect(knownText(null, "full", "PHP")).toBeNull();
  expect(knownText(c(2, 1), "full", "PHP")).toEqual({
    text: "2 known vulnerabilities · 1 unverified",
    warn: true,
  });
  expect(knownText(c(2, 0, false), "full", "PHP")?.text).toBe(
    "2 known vulnerabilities so far",
  );
  expect(knownText(c(0, 1, false), "self", "PHP")).toEqual({
    text: "not fully checked",
    warn: false,
  });
  expect(knownText(c(0), "self", "Spring Boot")?.text).toBe(
    "none known in Spring Boot itself; managed libraries not checked",
  );
  expect(knownText(c(0), "full", "PHP")).toEqual({
    text: "no known vulnerabilities",
    warn: false,
  });
});

test("UpgradeCell names the fix and what it carries", () => {
  const cell = (f: Parameters<typeof UpgradeCell>[0]["f"]) =>
    render(<UpgradeCell f={f} />).container;
  expect(cell(finding({ fixedIn: "" }))).toHaveTextContent("no fix yet");
  expect(cell(finding({ fixKnown: null }))).toHaveTextContent(/^8\.3\.36$/);
  const clean = cell(finding({ fixKnown: 2, cleanIn: "8.3.37" }));
  expect(clean).toHaveTextContent(/^8\.3\.37/);
  expect(
    within(clean).getByText(
      "8.3.36 fixes this but has 2 known vulnerabilities",
    ),
  ).toHaveClass("warn-t");
  expect(cell(finding({ fixKnown: 1, cleanIn: "8.3.36" }))).toHaveTextContent(
    "has 1 other known vulnerability",
  );
  // The newest release dropped the package: no fixed version is known.
  expect(cell(finding({ fixedIn: "", deploy: "0.1.25" }))).toHaveTextContent(
    /^deploy 0\.1\.25$/,
  );
  // A prerelease fix is no upgrade.
  const pre = cell(bazarrFinding());
  expect(pre).toHaveTextContent("no stable fix yet · 1.6.3-beta.11");
});

test("noFixWords names why there is no fix to patch to", () => {
  expect(noFixWords("prerelease", "2.0-rc1")).toEqual({
    text: "no stable fix yet",
    sub: "only in prerelease 2.0-rc1",
  });
  expect(noFixWords("older-line", "1.5.9", "1.6.5").sub).toBe(
    "fixed only in 1.5.9, an older line",
  );
  // The release only counts for "noimage".
  expect(noFixWords("noimage", "1.6.4", "1.6.5").sub).toBe(
    "fixed in 1.6.5, no image yet",
  );
  expect(noFixWords(undefined, "")).toEqual({
    text: "no fix yet",
    sub: "no release with the fix known",
  });
});

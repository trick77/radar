import { render, screen } from "@testing-library/react";

import {
  compareVersions,
  inRange,
  isVersion,
  lowestVersion,
  rangeText,
  VersionBar,
} from "./VersionBar";

const sep = `${String.fromCharCode(0x2002)}·${String.fromCharCode(0x2002)}`;

test("compareVersions orders numerically, pre-releases first", () => {
  const sorted = ["3.10.0", "3.9.2", "1.0.0", "1.0.0-rc1", "v2", "3.9"].sort(
    compareVersions,
  );
  expect(sorted).toEqual([
    "1.0.0-rc1",
    "1.0.0",
    "v2",
    "3.9",
    "3.9.2",
    "3.10.0",
  ]);
  expect(compareVersions("1.0.a", "1.0.b")).toBeLessThan(0);
  expect(compareVersions("6.6.2.Final", "6.6.2")).toBeLessThan(0);
  expect(lowestVersion(["10.1.58", "", "10.1.4"])).toBe("10.1.4");
  expect(isVersion("4.1.115.Final")).toBe(true);
  expect(isVersion("a1b2c3d")).toBe(false);
});

test("inRange and rangeText", () => {
  const r = { introduced: "2.0", fixed: "2.5", lastAffected: "" };
  expect(inRange("2.4.9", r)).toBe(true);
  expect(inRange("2.5", r)).toBe(false);
  expect(inRange("1.9", r)).toBe(false);
  expect(inRange("3", { introduced: "0", fixed: "", lastAffected: "3" })).toBe(
    true,
  );
  expect(rangeText(r)).toBe(`from 2.0${sep}fixed in 2.5`);
  expect(rangeText({ introduced: "0", fixed: "2.5", lastAffected: "" })).toBe(
    "before 2.5",
  );
  expect(rangeText({ introduced: "1", fixed: "", lastAffected: "1.4" })).toBe(
    `from 1${sep}through 1.4`,
  );
  expect(rangeText({ introduced: "", fixed: "", lastAffected: "" })).toBe(
    "all versions, no fix yet",
  );
});

test("a Python post release sorts after its release, before the next", () => {
  const sorted = ["1.82.3rc1", "1.82.3", "1.82.3.post1", "1.82.3.1", "1.82.4"];
  expect(sorted.slice().reverse().sort(compareVersions)).toEqual(sorted);
  expect(compareVersions("1.0.post1", "1.0rc1")).toBeGreaterThan(0);
  expect(compareVersions("1.0rc1", "1.0.post1")).toBeLessThan(0);
});

test("VersionBar draws a bar per range and marks the running version", () => {
  const { container } = render(
    <VersionBar
      pkg="org.apache.tomcat.embed:tomcat-embed-core"
      ecosystem="Maven"
      ranges={[
        { introduced: "10.1.0-M1", fixed: "10.1.35", lastAffected: "" },
        { introduced: "9.0.0", fixed: "", lastAffected: "9.0.98" },
      ]}
      versions={[]}
      running={["10.1.33"]}
    />,
  );
  expect(container.querySelectorAll(".bar")).toHaveLength(2);
  expect(
    screen.getByRole("img", {
      name: `Affected from 10.1.0-M1${sep}fixed in 10.1.35; your 10.1.33 is affected`,
    }),
  ).toBeInTheDocument();
});

test("VersionBar falls back to a list when it cannot draw", () => {
  render(
    <VersionBar
      pkg="x"
      ecosystem="GIT"
      ranges={[{ introduced: "abc123", fixed: "def456", lastAffected: "" }]}
      versions={[]}
      running={[]}
    />,
  );
  // The matcher compares against whitespace-collapsed text.
  expect(screen.getByText("from abc123 · fixed in def456")).toBeInTheDocument();
});

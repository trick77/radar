import {
  comparable,
  compareVersions,
  inRange,
  isVersion,
  lowestVersion,
} from "./versions";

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

test("inRange and comparable", () => {
  const r = { introduced: "2.0", fixed: "2.5", lastAffected: "" };
  expect(inRange("2.4.9", r)).toBe(true);
  expect(inRange("2.5", r)).toBe(false);
  expect(inRange("1.9", r)).toBe(false);
  expect(inRange("3", { introduced: "0", fixed: "", lastAffected: "3" })).toBe(
    true,
  );
  expect(comparable([r], ["2.4.9"])).toBe(true);
  expect(comparable([r], ["a1b2c3d"])).toBe(false);
  expect(comparable([], ["2.4.9"])).toBe(false);
  // A Debian version with an epoch is not compared.
  const deb = {
    introduced: "0",
    fixed: "1:10.0p1-7+deb13u5",
    lastAffected: "",
  };
  expect(comparable([deb], ["1:10.0p1-7+deb13u4"])).toBe(false);
  expect(comparable([r], ["1:2.4.9"])).toBe(false);
  // A version from an advisory is cut off before the pattern can backtrack.
  expect(isVersion(`1${"a".repeat(80)}~`)).toBe(false);
  expect(isVersion(`1.${"2".repeat(70)}`)).toBe(false);
  expect(
    comparable(
      [{ introduced: "abc123", fixed: "def456", lastAffected: "" }],
      [],
    ),
  ).toBe(false);
});

test("a Python post release sorts after its release, before the next", () => {
  const sorted = ["1.82.3rc1", "1.82.3", "1.82.3.post1", "1.82.3.1", "1.82.4"];
  expect(sorted.slice().reverse().sort(compareVersions)).toEqual(sorted);
  expect(compareVersions("1.0.post1", "1.0rc1")).toBeGreaterThan(0);
  expect(compareVersions("1.0rc1", "1.0.post1")).toBeLessThan(0);
});

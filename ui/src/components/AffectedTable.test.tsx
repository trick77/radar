import { render, screen, within } from "@testing-library/react";

import {
  type AffectedPkg,
  AffectedTable,
  affectedText,
  type Mine,
  place,
} from "./AffectedTable";

const range = (introduced: string, fixed: string, lastAffected = "") => ({
  introduced,
  fixed,
  lastAffected,
});

const mine = (version: string, fixedIn = ""): Mine => ({ version, fixedIn });

// rows renders one package and returns the text of its rows' cells.
function rows(a: Partial<AffectedPkg>, running: Mine[]): (string | null)[][] {
  const { unmount } = render(
    <AffectedTable
      pkgs={[{ package: "p", ecosystem: "", ranges: [], versions: [], ...a }]}
      running={[running]}
    />,
  );
  const out = screen
    .getAllByRole("row")
    .slice(1)
    .map((row) =>
      within(row)
        .getAllByRole("cell")
        .map((c) => c.textContent),
    );
  unmount();
  return out;
}

test("affectedText says where a range begins and ends", () => {
  expect(affectedText(range("2.0", "2.5"))).toBe("from 2.0");
  expect(affectedText(range("1", "", "1.4"))).toBe("from 1 through 1.4");
  expect(affectedText(range("2.0", ""))).toBe("from 2.0");
  expect(affectedText(range("0", "2.5"))).toBe("every version before the fix");
  expect(affectedText(range("", "", "1.4"))).toBe("through 1.4");
  expect(affectedText(range("", ""))).toBe("all versions");
});

test("a row per range, the one that holds the running version marked", () => {
  render(
    <AffectedTable
      pkgs={[
        {
          package: "org.apache.tomcat.embed:tomcat-embed-core",
          ecosystem: "Maven",
          ranges: [
            range("10.1.0-M1", "10.1.35"),
            range("9.0.0", "", "9.0.98"),
            range("0", ""),
          ],
          versions: ["9.0.1"],
        },
      ]}
      running={[[mine("10.1.33")]]}
    />,
  );
  const all = screen.getAllByRole("row");
  const cells = (row: HTMLElement) =>
    within(row)
      .getAllByRole("cell")
      .map((c) => c.textContent);
  expect(cells(all[1])).toEqual([
    "org.apache.tomcat.embed:tomcat-embed-core Maven",
    "from 10.1.0-M1",
    "10.1.35",
    "10.1.33 affected",
  ]);
  expect(all[1]).not.toHaveClass("quiet");
  expect(cells(all[2]).slice(1)).toEqual([
    "from 9.0.0 through 9.0.98",
    "after 9.0.98",
    "not in this range",
  ]);
  expect(all[2]).toHaveClass("quiet");
  // A range without a beginning or an end holds every version.
  expect(cells(all[3]).slice(1)).toEqual([
    "all versions",
    "no fix yet",
    "10.1.33 affected",
  ]);
  // The ranges hold the version: no row for the listed releases.
  expect(all).toHaveLength(4);
});

test("the finding's own fix names the row, without comparing", () => {
  // Debian orders "+deb13u1" after the plain version and has an epoch: this
  // file cannot compare that, the hub did.
  const deb = [
    range("0", "1:10.0p1-7+deb13u1"),
    range("0", "1:9.2p1-2+deb12u9"),
  ];
  expect(place(deb, mine("1:10.0p1-7", "1:10.0p1-7+deb13u1"))).toEqual({
    hits: [0],
    unknown: [],
  });
  expect(
    rows({ ranges: deb }, [mine("1:10.0p1-7", "1:10.0p1-7+deb13u1")]),
  ).toEqual([
    [
      "p",
      "every version before the fix",
      "1:10.0p1-7+deb13u1",
      "1:10.0p1-7 affected",
    ],
    [
      "p",
      "every version before the fix",
      "1:9.2p1-2+deb12u9",
      "not in this range",
    ],
  ]);
  // Without a fix to go by, an epoch is not compared at all.
  expect(place(deb, mine("1:10.0p1-7"))).toEqual({ hits: [], unknown: [0, 1] });
  // Every version is affected: also one that cannot be compared.
  expect(
    rows({ ranges: [range("0", "")] }, [mine("1:10.0p1-7+deb13u4")]),
  ).toEqual([
    ["p", "all versions", "no fix yet", "1:10.0p1-7+deb13u4 affected"],
  ]);
});

test("each version in use is placed by itself", () => {
  // "~" is no version this file compares; 2.4.57-2 is.
  expect(
    rows({ ranges: [range("2.4.0", "2.4.60")] }, [
      mine("2.4.57-2"),
      mine("2.4.52-1~deb11u2"),
    ]),
  ).toEqual([
    [
      "p",
      "from 2.4.0",
      "2.4.60",
      "2.4.57-2 affected, 2.4.52-1~deb11u2 cannot be compared",
    ],
  ]);
  expect(rows({ ranges: [range("abc123", "def456")] }, [mine("1.3")])).toEqual([
    ["p", "from abc123", "def456", "1.3 cannot be compared"],
  ]);
  // Nothing in use belongs to the package: the last cell stays empty.
  expect(rows({ ranges: [range("1", "2")] }, [])).toEqual([
    ["p", "from 1", "2", ""],
  ]);
});

test("listed releases get a row where the ranges do not say it", () => {
  // A release listed beside a range that does not hold it.
  expect(
    rows({ ranges: [range("2.0", "2.5")], versions: ["1.2.3"] }, [
      mine("v1.2.3"),
    ]),
  ).toEqual([
    ["p", "from 2.0", "2.5", "not in this range"],
    ["p", "releases 1.2.3", "", "v1.2.3 affected"],
  ]);
  // No range at all, and a version that is not listed.
  expect(rows({ versions: ["2.0"] }, [mine("2.1")])).toEqual([
    ["p", "releases 2.0", "", "not among them"],
  ]);
  // Ranges that cannot be compared: the releases are listed too.
  expect(
    rows({ ranges: [range("abc123", "def456")], versions: ["1.2", "1.3"] }, [])
      .length,
  ).toBe(2);
  // A long list is cut.
  const many = Array.from({ length: 15 }, (_, i) => `1.${i}`);
  expect(rows({ versions: many }, [])[0][1]).toBe(
    `releases ${many.slice(0, 12).join(", ")} and 3 more`,
  );
  expect(rows({}, [])).toEqual([["p", "no versions listed", "", ""]]);
});

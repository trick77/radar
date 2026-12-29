import { render, screen, within } from "@testing-library/react";

import { AffectedTable, affectedText } from "./AffectedTable";

const range = (introduced: string, fixed: string, lastAffected = "") => ({
  introduced,
  fixed,
  lastAffected,
});

const cells = (row: HTMLElement) =>
  within(row)
    .getAllByRole("cell")
    .map((c) => c.textContent);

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
      running={[["10.1.33"]]}
    />,
  );
  const [, mine, other, open] = screen.getAllByRole("row");
  expect(cells(mine)).toEqual([
    "org.apache.tomcat.embed:tomcat-embed-core Maven",
    "from 10.1.0-M1",
    "10.1.35",
    "10.1.33 affected",
  ]);
  expect(mine).not.toHaveClass("quiet");
  expect(cells(other).slice(1)).toEqual([
    "from 9.0.0 through 9.0.98",
    "after 9.0.98",
    "not in this range",
  ]);
  expect(other).toHaveClass("quiet");
  // A range without a beginning or an end holds every version.
  expect(cells(open).slice(1)).toEqual([
    "all versions",
    "no fix yet",
    "10.1.33 affected",
  ]);
  // Ranges that can be compared say it all: no row for the listed releases.
  expect(screen.getAllByRole("row")).toHaveLength(4);
});

test("what cannot be compared makes no claim, listed releases are matched", () => {
  render(
    <AffectedTable
      pkgs={[
        {
          package: "x",
          ecosystem: "GIT",
          ranges: [range("abc123", "def456")],
          versions: ["1.2", "1.3"],
        },
        { package: "y", ecosystem: "", ranges: [], versions: ["2.0"] },
        { package: "z", ecosystem: "", ranges: [], versions: [] },
        {
          package: "openssh",
          ecosystem: "Debian:13",
          ranges: [range("0", "")],
          versions: [],
        },
        {
          package: "w",
          ecosystem: "",
          ranges: [range("1", "2")],
          versions: [],
        },
      ]}
      running={[["1.3"], ["2.1"], [], ["1:10.0p1-7+deb13u4"], []]}
    />,
  );
  const [, hash, listed, other, none, deb, unused] = screen.getAllByRole("row");
  // Every version is affected: also one with an epoch, which cannot be compared.
  expect(cells(deb)).toEqual([
    "openssh Debian:13",
    "all versions",
    "no fix yet",
    "1:10.0p1-7+deb13u4 affected",
  ]);
  expect(cells(hash)).toEqual([
    "x GIT",
    "from abc123",
    "def456",
    "1.3 cannot be compared",
  ]);
  expect(cells(listed).slice(1)).toEqual([
    "releases 1.2, 1.3",
    "",
    "1.3 affected",
  ]);
  expect(cells(other)).toEqual(["y", "releases 2.0", "", "not among them"]);
  expect(cells(none)).toEqual(["z", "no versions listed", "", ""]);
  // Nothing in use belongs to the package: the last cell stays empty.
  expect(cells(unused)).toEqual(["w", "from 1", "2", ""]);
});

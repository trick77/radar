import { render, screen } from "@testing-library/react";

import { finding } from "../test/fixtures";
import { FindingsTable } from "./FindingsTable";
import { NotFound, isNotFound } from "./NotFound";
import { SignalTile } from "./SignalTile";
import { Count, supportLine, SupportText } from "./Support";
import { Timeline } from "./Timeline";
import {
  axis,
  compareVersions,
  drawable,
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
  expect(compareVersions("1.0", "1.0")).toBe(0);
  expect(compareVersions("1.0.a", "1.0.b")).toBeLessThan(0);
  expect(compareVersions("1.0.b", "1.0.a")).toBeGreaterThan(0);
  expect(compareVersions("1.0.1", "1.0.rc")).toBeGreaterThan(0);
  expect(compareVersions("6.6.2.Final", "6.6.2")).toBeLessThan(0);
});

test("lowestVersion, isVersion, inRange, rangeText", () => {
  expect(lowestVersion(["10.1.58", "", "10.1.35", "10.1.4"])).toBe("10.1.4");
  expect(lowestVersion(["", ""])).toBe("");
  expect(isVersion("25.0.5.0.3")).toBe(true);
  expect(isVersion("4.1.115.Final")).toBe(true);
  expect(isVersion("a1b2c3d")).toBe(false);

  const r = { introduced: "2.0", fixed: "2.5", lastAffected: "" };
  expect(inRange("2.4.9", r)).toBe(true);
  expect(inRange("2.5", r)).toBe(false);
  expect(inRange("1.9", r)).toBe(false);
  expect(inRange("3", { introduced: "0", fixed: "", lastAffected: "3" })).toBe(
    true,
  );
  expect(inRange("9", { introduced: "", fixed: "", lastAffected: "" })).toBe(
    true,
  );

  expect(rangeText(r)).toBe(`from 2.0${sep}fixed in 2.5`);
  expect(rangeText({ introduced: "0", fixed: "2.5", lastAffected: "" })).toBe(
    "before 2.5",
  );
  expect(rangeText({ introduced: "1", fixed: "", lastAffected: "1.4" })).toBe(
    `from 1${sep}through 1.4`,
  );
  expect(rangeText({ introduced: "1", fixed: "", lastAffected: "" })).toBe(
    `from 1${sep}no fix yet`,
  );
  expect(rangeText({ introduced: "", fixed: "", lastAffected: "" })).toBe(
    "all versions, no fix yet",
  );
});

test("axis spreads the boundaries evenly", () => {
  const at = axis([{ introduced: "1", fixed: "3", lastAffected: "" }], ["2"]);
  expect(at("1")).toBe(5);
  expect(at("2")).toBe(45);
  expect(at("3")).toBe(85);
  expect(
    axis([{ introduced: "0", fixed: "3", lastAffected: "" }], [])("3"),
  ).toBe(45);
  expect(drawable([], [])).toBe(false);
  expect(
    drawable([{ introduced: "abc123", fixed: "", lastAffected: "" }], []),
  ).toBe(false);
});

test("VersionBar draws a bar per range and marks the running version", () => {
  const { container } = render(
    <VersionBar
      pkg="org.apache.tomcat.embed:tomcat-embed-core"
      ecosystem="Maven"
      ranges={[
        { introduced: "10.1.0-M1", fixed: "10.1.35", lastAffected: "" },
        { introduced: "9.0.0", fixed: "", lastAffected: "9.0.98" },
        { introduced: "11.0.0", fixed: "", lastAffected: "" },
      ]}
      versions={[]}
      running={["10.1.33"]}
    />,
  );
  expect(container.querySelectorAll(".bar")).toHaveLength(3);
  expect(container.querySelectorAll(".bar u")).toHaveLength(1);
  expect(container.querySelectorAll(".bar em")).toHaveLength(3);
  expect(screen.getByText("your 10.1.33 is affected")).toBeInTheDocument();
  expect(
    screen.getByRole("img", {
      name: `Affected from 10.1.0-M1${sep}fixed in 10.1.35; your 10.1.33 is affected`,
    }),
  ).toBeInTheDocument();
  expect(screen.getByText("Maven")).toBeInTheDocument();
});

test("VersionBar falls back to a list when it cannot draw", () => {
  const { rerender } = render(
    <VersionBar
      pkg="temurin-25"
      ecosystem=""
      ranges={[]}
      versions={["25.0.5.0.3"]}
      running={["25.0.4"]}
    />,
  );
  expect(screen.getByText("25.0.5.0.3")).toBeInTheDocument();
  expect(screen.getByText("25.0.4")).toBeInTheDocument();

  rerender(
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

  rerender(
    <VersionBar pkg="y" ecosystem="" ranges={[]} versions={[]} running={[]} />,
  );
  expect(screen.getByText("no versions listed")).toBeInTheDocument();
});

test("Timeline lists events with a word for their kind", () => {
  const { rerender } = render(
    <Timeline
      rows={[
        { at: "2026-11-17T00:00:00Z", kind: "kev", text: "Added to CISA KEV" },
        { at: "2026-11-18T00:00:00Z", kind: "other", text: "Something" },
      ]}
    />,
  );
  expect(screen.getByText("KEV")).toHaveClass("kind-kev");
  expect(screen.getByText("other")).toBeInTheDocument();
  expect(screen.getByText("17.11.2026 01:00")).toBeInTheDocument();
  rerender(<Timeline rows={[]} />);
  expect(screen.getByText("No events yet.")).toBeInTheDocument();
});

test("SignalTile, Support, Count, NotFound", () => {
  render(
    <>
      <SignalTile label="KEV" value="listed" tone="bad">
        since today
      </SignalTile>
      <SignalTile label="Exploit" value="none known" />
      <SupportText r={{ support: "eol", eol: "2025-12-31T00:00:00Z" }} />
      <SupportText r={{ support: "eol", eol: "2024-12-31T00:00:00Z" }} quiet />
      <SupportText r={{ support: "unknown", eol: null }} />
      <Count n={0} level="now" />
      <NotFound what="product" />
    </>,
  );
  expect(screen.getByText("listed")).toHaveClass("v", "tone-bad");
  expect(screen.getByText("since today")).toHaveClass("s");
  expect(screen.getByText("end of life since 31.12.2025")).toHaveClass(
    "warn-t",
  );
  expect(screen.getByText("end of life since 31.12.2024")).toHaveClass(
    "text-muted",
  );
  expect(screen.getByText("support unknown")).toBeInTheDocument();
  expect(screen.getByText("0")).toHaveClass("cnt-z");
  expect(
    screen.getByRole("link", { name: "Back to the overview" }),
  ).toHaveAttribute("href", "/");
  expect(
    supportLine({ support: "unknown", eol: "2025-01-01T00:00:00Z" }),
  ).toBeNull();
  expect(isNotFound(undefined)).toBe(false);
  expect(isNotFound(new Error("x"))).toBe(false);
  expect(isNotFound(Object.assign(new Error("x"), { status: 404 }))).toBe(true);
});

test("FindingsTable without the product column names the component", () => {
  render(
    <FindingsTable
      findings={[
        finding({
          productId: "spring-boot",
          component: "tomcat",
          version: "10.1.33",
          running: "3.4.0",
        }),
      ]}
      showProduct={false}
      empty="none"
    />,
  );
  expect(screen.queryByRole("columnheader", { name: "Product" })).toBeNull();
  expect(screen.getByText(/tomcat 10\.1\.33 in 3\.4\.0/)).toBeInTheDocument();
});

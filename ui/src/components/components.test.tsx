import { fireEvent, render, screen } from "@testing-library/react";

import { finding, overview } from "../test/fixtures";
import { Cell } from "./Cell";
import { Empty, SkeletonRows } from "./Empty";
import { ErrorNote } from "./ErrorNote";
import { Header } from "./Header";
import { isLevel, LevelBadge } from "./LevelBadge";
import { iconFor, ProductIcon } from "./ProductIcon";
import { SignalChips } from "./SignalChips";
import { gridStep, TrendChart } from "./TrendChart";

test("LevelBadge says the action in words", () => {
  render(
    <>
      <LevelBadge level="now" />
      <LevelBadge level="clear" />
    </>,
  );
  expect(screen.getByText("Patch now")).toHaveClass("do", "do-now");
  expect(screen.getByText("Nothing to do")).toBeInTheDocument();
  expect(isLevel("soon")).toBe(true);
  expect(isLevel("clear")).toBe(false);
  expect(isLevel(null)).toBe(false);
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
  expect(screen.getByText("patch now")).toBeInTheDocument();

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

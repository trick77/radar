import { render } from "@testing-library/react";

import { before, counted, dayNumber, Spark } from "./Spark";

// Noon, so no test stands on the edge of a day.
const now = Date.parse("2026-12-20T12:00:00Z");
const trend = [
  { day: "2026-11-20", listed: 100 },
  { day: "2026-12-12", listed: 169 },
  { day: "2026-12-19", listed: 210 },
];

test("a day is counted in UTC, whatever the hour", () => {
  expect(dayNumber("2026-12-20")).toBe(dayNumber(now));
  expect(dayNumber(Date.parse("2026-12-20T23:59:59Z"))).toBe(dayNumber(now));
  expect(dayNumber(Date.parse("2026-12-21T00:00:00Z"))).toBe(
    dayNumber(now) + 1,
  );
});

test("the count to compare with is the last one old enough", () => {
  expect(before(trend, 1, now)).toBe(210);
  expect(before(trend, 7, now)).toBe(169);
  // The day itself counts.
  expect(before(trend, 8, now)).toBe(169);
  expect(before(trend, 9, now)).toBe(100);
  expect(before(trend, 30, now)).toBe(100);
  expect(before(trend, 31, now)).toBeUndefined();
  expect(before([], 1, now)).toBeUndefined();
  // Today's own count is nothing to compare today with.
  expect(before([{ day: "2026-12-20", listed: 5 }], 1, now)).toBeUndefined();
});

test("the trend is as old as its first count", () => {
  expect(counted(trend, now)).toBe(31);
  expect(counted([{ day: "2026-12-20", listed: 5 }], now)).toBe(1);
  expect(counted([], now)).toBe(1);
});

test("the line ends at what is listed now and marks the day compared with", () => {
  const { container } = render(
    <Spark trend={trend} listed={214} back={7} now={now} />,
  );
  const points = container
    .querySelector(".spark-line")!
    .getAttribute("points")!
    .split(" ");
  // The three days and today; the first lies on the left edge, today on the
  // right one and, being the highest, at the top.
  expect(points).toHaveLength(4);
  expect(points[0]).toMatch(/^0\.0,/);
  expect(points[3]).toBe("150.0,3.0");
  expect(container.querySelector(".spark-now")).toHaveAttribute("cx", "150");
  // 8 days back is the count a week ago is compared with.
  expect(
    Number(container.querySelector(".spark-from")!.getAttribute("cx")),
  ).toBeCloseTo(110);
  expect(container).toHaveTextContent("30 days100–214");
});

test("a count of today replaces today's point, an older day falls out", () => {
  const { container } = render(
    <Spark
      trend={[
        { day: "2026-11-01", listed: 999 },
        { day: "2026-12-19", listed: 4 },
        { day: "2026-12-20", listed: 5 },
      ]}
      listed={6}
      back={30}
      now={now}
    />,
  );
  expect(
    container.querySelector(".spark-line")!.getAttribute("points")!.split(" "),
  ).toHaveLength(2);
  expect(container).toHaveTextContent("4–6");
  // Nothing is 30 days old: no day to mark.
  expect(container.querySelector(".spark-then")).toBeNull();
});

test("without a count for now the line ends at the last day counted", () => {
  const { container } = render(
    <Spark
      trend={[...trend, { day: "2026-12-20", listed: 212 }]}
      listed={null}
      back={7}
      now={now}
    />,
  );
  const points = container
    .querySelector(".spark-line")!
    .getAttribute("points")!
    .split(" ");
  expect(points).toHaveLength(4);
  expect(container).toHaveTextContent("100–212");
});

test("one count is no line", () => {
  const { container } = render(
    <Spark trend={[]} listed={6} back={7} now={now} />,
  );
  expect(container).toBeEmptyDOMElement();
});

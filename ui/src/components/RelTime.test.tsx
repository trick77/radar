import { act, render, screen } from "@testing-library/react";

import {
  age,
  formatDate,
  formatDateTime,
  relative,
  RelTime,
  span,
} from "./RelTime";

const at = Date.parse("2026-12-04T12:00:00Z");
const ago = (ms: number) => new Date(at - ms).toISOString();
const min = 60_000;

test("relative", () => {
  expect(relative(ago(10_000), at)).toBe("just now");
  expect(relative(ago(5 * min), at)).toBe("5 min ago");
  expect(relative(ago(3 * 60 * min), at)).toBe("3 h ago");
  expect(relative(ago(24 * 60 * min), at)).toBe("1 day ago");
  expect(relative(ago(5 * 24 * 60 * min), at)).toBe("5 days ago");
  expect(relative(ago(-2 * 60 * min), at)).toBe("in 2 h");
  expect(relative("2026-10-01T10:00:00Z", at)).toBe("01.10.2026");
  expect(relative("nonsense", at)).toBe("");
});

test("age", () => {
  expect(age(ago(10 * min), at)).toBe("under an hour");
  expect(age(ago(5 * 60 * min), at)).toBe("5 h");
  expect(age(ago(24 * 60 * min), at)).toBe("1 day");
  expect(age(ago(43 * 24 * 60 * min), at)).toBe("43 days");
  expect(age("nonsense", at)).toBe("");
});

test("span: days, then months, then years", () => {
  const days = (n: number) => span(ago(n * 24 * 60 * min), at);
  expect(days(1)).toBe("1 day");
  expect(days(60)).toBe("60 days");
  expect(days(61)).toBe("2 months");
  expect(days(608)).toBe("19 months");
  expect(days(800)).toBe("2 years");
  expect(span("nonsense", at)).toBe("");
});

test("dates are local", () => {
  expect(formatDate("2026-11-19T23:30:00Z")).toBe("20.11.2026");
  expect(formatDateTime("2026-11-19T15:02:00Z")).toBe("19.11.2026 16:02");
});

test("RelTime ticks with the clock", () => {
  vi.useFakeTimers();
  try {
    vi.setSystemTime(at);
    const iso = new Date(at - 30_000).toISOString();
    const { unmount } = render(<RelTime at={iso} />);
    expect(screen.getByText("just now")).toHaveAttribute("dateTime", iso);
    act(() => {
      vi.advanceTimersByTime(2 * min);
    });
    expect(screen.getByText("2 min ago")).toBeInTheDocument();
    unmount();
  } finally {
    vi.useRealTimers();
  }
});

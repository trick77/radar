import { act, renderHook, waitFor } from "@testing-library/react";

import { subscribe } from "./api/client";
import { onChange, refreshMs, useApi } from "./data";

vi.mock("./api/client", () => ({ subscribe: vi.fn() }));

const subscribeMock = vi.mocked(subscribe);
let fire: () => void = () => {};
const close = vi.fn();

beforeEach(() => {
  close.mockClear();
  subscribeMock.mockReset();
  subscribeMock.mockImplementation((cb) => {
    fire = cb;
    return close;
  });
});

test("loads, then keeps the data while a change refetches", async () => {
  let n = 0;
  let release: () => void = () => {};
  const fetcher = vi.fn(() => {
    n++;
    if (n === 1) return Promise.resolve(n);
    return new Promise<number>((res) => {
      const v = n;
      release = () => res(v);
    });
  });
  const { result, unmount } = renderHook(() => useApi(fetcher, []));
  expect(result.current.loading).toBe(true);
  await waitFor(() => expect(result.current.data).toBe(1));
  expect(result.current.loading).toBe(false);

  act(() => fire());
  expect(result.current.loading).toBe(true);
  expect(result.current.data).toBe(1);
  await act(async () => release());
  expect(result.current.data).toBe(2);

  unmount();
  expect(close).toHaveBeenCalled();
});

test("keeps the last data on an error and recovers on reload", async () => {
  const fetcher = vi
    .fn<() => Promise<string>>()
    .mockResolvedValueOnce("a")
    .mockRejectedValueOnce(new Error("down"))
    .mockRejectedValueOnce("plain")
    .mockResolvedValueOnce("b");
  const { result } = renderHook(() => useApi(fetcher, []));
  await waitFor(() => expect(result.current.data).toBe("a"));
  act(() => result.current.reload());
  await waitFor(() => expect(result.current.error?.message).toBe("down"));
  expect(result.current.data).toBe("a");
  act(() => result.current.reload());
  await waitFor(() => expect(result.current.error?.message).toBe("plain"));
  act(() => result.current.reload());
  await waitFor(() => expect(result.current.data).toBe("b"));
  expect(result.current.error).toBeUndefined();
});

test("refetches when deps change and every minute", async () => {
  vi.useFakeTimers();
  try {
    const fetcher = vi.fn((x: number) => Promise.resolve(x));
    const { result, rerender } = renderHook(
      ({ x }) => useApi(() => fetcher(x), [x]),
      { initialProps: { x: 1 } },
    );
    await act(async () => {});
    expect(result.current.data).toBe(1);
    rerender({ x: 2 });
    await act(async () => {});
    expect(result.current.data).toBe(2);
    expect(fetcher).toHaveBeenCalledTimes(2);
    await act(async () => {
      vi.advanceTimersByTime(refreshMs);
    });
    expect(fetcher).toHaveBeenCalledTimes(3);
  } finally {
    vi.useRealTimers();
  }
});

test("shares one stream between listeners", () => {
  const a = vi.fn();
  const b = vi.fn();
  const offA = onChange(a);
  const offB = onChange(b);
  expect(subscribeMock).toHaveBeenCalledTimes(1);
  fire();
  expect(a).toHaveBeenCalledTimes(1);
  expect(b).toHaveBeenCalledTimes(1);
  offA();
  expect(close).not.toHaveBeenCalled();
  offB();
  expect(close).toHaveBeenCalledTimes(1);
});

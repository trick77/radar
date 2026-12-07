import { waitFor } from "@testing-library/react";

import {
  ApiError,
  findingsQuery,
  getFindings,
  getMute,
  getOverview,
  getProduct,
  getVuln,
  me,
  postMute,
  subscribe,
} from "./client";

type Call = { url: string; init: RequestInit | undefined };

function stubFetch(
  status: number,
  body: string,
  statusText = "",
): { calls: Call[] } {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      return new Response(body, { status, statusText });
    }),
  );
  return { calls };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

test("builds each route's URL", async () => {
  const { calls } = stubFetch(200, "{}");
  await getOverview();
  await getProduct("spring boot");
  await getVuln("CVE-2026-1111");
  await getMute("a1.b/c");
  expect(calls.map((c) => c.url)).toEqual([
    "/api/v1/overview",
    "/api/v1/products/spring%20boot",
    "/api/v1/vulns/CVE-2026-1111",
    "/api/v1/mute/a1.b%2Fc",
  ]);
  expect(calls[0].init?.method).toBeUndefined();
});

test("builds the findings query from the set params only", async () => {
  expect(findingsQuery()).toBe("");
  expect(findingsQuery({ resolved: false, q: "" })).toBe("");
  expect(
    findingsQuery({
      product: "boot",
      level: "now",
      q: "sql injection",
      resolved: true,
    }),
  ).toBe("?product=boot&level=now&q=sql+injection&resolved=1");

  const { calls } = stubFetch(200, '{"findings":[]}');
  const res = await getFindings({ level: "watch" });
  expect(res).toEqual({ findings: [] });
  expect(calls[0].url).toBe("/api/v1/findings?level=watch");
  await getFindings();
  expect(calls[1].url).toBe("/api/v1/findings");
});

test("posts a mute as JSON", async () => {
  const { calls } = stubFetch(200, '{"muted":true}');
  const state = await postMute("tok", "mute", "patched");
  expect(state.muted).toBe(true);
  expect(calls[0].url).toBe("/api/v1/mute/tok");
  expect(calls[0].init?.method).toBe("POST");
  expect(calls[0].init?.body).toBe('{"action":"mute","note":"patched"}');
  expect(new Headers(calls[0].init?.headers).get("Content-Type")).toBe(
    "application/json",
  );

  await postMute("tok", "unmute");
  expect(calls[1].init?.body).toBe('{"action":"unmute","note":""}');
});

test("maps a non-2xx answer to ApiError with the backend's message", async () => {
  stubFetch(404, '{"error":"not found"}');
  const err = await getProduct("nope").catch((e: unknown) => e);
  expect(err).toBeInstanceOf(ApiError);
  expect(err).toMatchObject({ status: 404, message: "not found" });
});

// A reload, not a jump to /login: only the gate remembers the page to return to.
test("a 401 reloads the page through the sign-in gate and still throws", async () => {
  const reload = vi.fn();
  const assign = vi.fn();
  vi.stubGlobal("location", { ...window.location, reload, assign });
  stubFetch(401, '{"error":"sign in"}');
  await expect(getOverview()).rejects.toMatchObject({
    status: 401,
    message: "sign in",
  });
  expect(reload).toHaveBeenCalledTimes(1);
  expect(assign).not.toHaveBeenCalled();

  reload.mockClear();
  stubFetch(403, '{"error":"no"}');
  await expect(getOverview()).rejects.toMatchObject({ status: 403 });
  expect(reload).not.toHaveBeenCalled();
});

test("me asks who is signed in", async () => {
  const { calls } = stubFetch(200, '{"name":"admin token"}');
  await expect(me()).resolves.toEqual({ name: "admin token" });
  expect(calls[0].url).toBe("/api/v1/me");
});

test("falls back to the status text when the error body is not JSON", async () => {
  stubFetch(502, "<html>bad gateway</html>", "Bad Gateway");
  await expect(getOverview()).rejects.toMatchObject({
    status: 502,
    message: "Bad Gateway",
  });

  stubFetch(500, '{"other":1}');
  await expect(getOverview()).rejects.toMatchObject({
    status: 500,
    message: "HTTP 500",
  });
});

class FakeEventSource {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSED = 2;
  static last: FakeEventSource | undefined;
  readonly url: string;
  readyState = FakeEventSource.OPEN;
  closed = false;
  private listeners = new Map<string, Set<() => void>>();

  constructor(url: string) {
    this.url = url;
    FakeEventSource.last = this;
  }

  addEventListener(name: string, fn: () => void) {
    if (!this.listeners.has(name)) this.listeners.set(name, new Set());
    this.listeners.get(name)?.add(fn);
  }

  removeEventListener(name: string, fn: () => void) {
    this.listeners.get(name)?.delete(fn);
  }

  emit(name: string) {
    this.listeners.get(name)?.forEach((fn) => fn());
  }

  close() {
    this.closed = true;
  }
}

test("subscribe calls back on each change event until closed", () => {
  vi.stubGlobal("EventSource", FakeEventSource);
  const onChange = vi.fn();
  const stop = subscribe(onChange);
  const es = FakeEventSource.last;
  expect(es?.url).toBe("/api/v1/events");
  es?.emit("change");
  es?.emit("message");
  es?.emit("change");
  expect(onChange).toHaveBeenCalledTimes(2);
  stop();
  expect(es?.closed).toBe(true);
  es?.emit("change");
  expect(onChange).toHaveBeenCalledTimes(2);
});

test("a refused stream probes me once, a reconnecting one does not", async () => {
  vi.stubGlobal("EventSource", FakeEventSource);
  const { calls } = stubFetch(200, '{"name":"admin token"}');
  const stop = subscribe(() => {});
  const es = FakeEventSource.last;
  if (!es) throw new Error("no stream");

  es.readyState = FakeEventSource.CONNECTING;
  es.emit("error");
  expect(calls).toHaveLength(0);

  es.readyState = FakeEventSource.CLOSED;
  es.emit("error");
  es.emit("error");
  await waitFor(() => expect(calls).toHaveLength(1));
  expect(calls[0].url).toBe("/api/v1/me");
  stop();
});

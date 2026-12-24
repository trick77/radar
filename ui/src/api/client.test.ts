import { waitFor } from "@testing-library/react";

import {
  addEntry,
  ApiError,
  deleteEntry,
  findingsQuery,
  getAddress,
  getFindings,
  getMute,
  getNetwork,
  getOverview,
  getProduct,
  postMute,
  setRunning,
  subjectFromPath,
  subjectPath,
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

test("builds route URLs and the findings query", async () => {
  expect(findingsQuery({ resolved: false, q: "" })).toBe("");
  expect(
    findingsQuery({
      product: "boot",
      level: "now",
      q: "sql x",
      resolved: true,
    }),
  ).toBe("?product=boot&level=now&q=sql+x&resolved=1");

  const { calls } = stubFetch(200, "{}");
  await getProduct("spring boot");
  await getMute("a1.b/c");
  await getFindings({ level: "watch" });
  expect(calls.map((c) => c.url)).toEqual([
    "/api/v1/products/spring%20boot",
    "/api/v1/mute/a1.b%2Fc",
    "/api/v1/findings?level=watch",
  ]);
  expect(calls[0].init?.method).toBeUndefined();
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
});

test("posts a running version as JSON", async () => {
  const { calls } = stubFetch(200, '{"product":{"id":"a b"}}');
  const d = await setRunning("a b", "1.98.1", "");
  expect(d.product.id).toBe("a b");
  expect(calls).toHaveLength(1);
  expect(calls[0].url).toBe("/api/v1/products/a%20b/running");
  expect(calls[0].init?.method).toBe("POST");
  expect(calls[0].init?.body).toBe('{"from":"1.98.1","to":""}');
  expect(new Headers(calls[0].init?.headers).get("Content-Type")).toBe(
    "application/json",
  );
});

test("reads the network and an address, a prefix without its slash", async () => {
  expect(findingsQuery({ type: "listing", q: "cins" })).toBe(
    "?type=listing&q=cins",
  );
  expect(subjectPath("203.0.113.128/25")).toBe("203.0.113.128-25");
  expect(subjectFromPath("203.0.113.128-25")).toBe("203.0.113.128/25");

  const { calls } = stubFetch(200, "{}");
  await getNetwork();
  await getAddress("203.0.113.128/25");
  await getAddress("2001:db8::1");
  expect(calls.map((c) => c.url)).toEqual([
    "/api/v1/network",
    "/api/v1/network/addresses/203.0.113.128-25",
    "/api/v1/network/addresses/2001%3Adb8%3A%3A1",
  ]);
});

test("adds an entry as JSON; a refused one says why", async () => {
  const { calls } = stubFetch(201, '{"id":7}');
  const e = await addEntry("203.0.113.0/24", "office");
  expect(e.id).toBe(7);
  expect(calls[0].url).toBe("/api/v1/network/entries");
  expect(calls[0].init?.method).toBe("POST");
  expect(calls[0].init?.body).toBe(
    '{"value":"203.0.113.0/24","label":"office"}',
  );
  expect(new Headers(calls[0].init?.headers).get("Content-Type")).toBe(
    "application/json",
  );

  stubFetch(409, '{"error":"already watched"}');
  await expect(addEntry("203.0.113.0/24", "")).rejects.toMatchObject({
    status: 409,
    message: "already watched",
  });
});

test("deletes an entry; the empty 204 is no error", async () => {
  const fetched = vi.fn(async () => new Response(null, { status: 204 }));
  vi.stubGlobal("fetch", fetched);
  await expect(deleteEntry(7)).resolves.toBeUndefined();
  expect(fetched).toHaveBeenCalledWith(
    "/api/v1/network/entries/7",
    expect.objectContaining({ method: "DELETE" }),
  );
});

test("maps a non-2xx answer to ApiError", async () => {
  stubFetch(404, '{"error":"not found"}');
  const err = await getProduct("nope").catch((e: unknown) => e);
  expect(err).toBeInstanceOf(ApiError);
  expect(err).toMatchObject({ status: 404, message: "not found" });

  stubFetch(502, "<html>bad gateway</html>", "Bad Gateway");
  await expect(getOverview()).rejects.toMatchObject({
    status: 502,
    message: "Bad Gateway",
  });
});

// A reload, not a jump to /login: only the gate remembers the page to return to.
test("a 401 reloads the page through the sign-in gate and still throws", async () => {
  const reload = vi.fn();
  const assign = vi.fn();
  vi.stubGlobal("location", { ...window.location, reload, assign });
  stubFetch(401, '{"error":"sign in"}');
  await expect(getOverview()).rejects.toMatchObject({ status: 401 });
  expect(reload).toHaveBeenCalledTimes(1);
  expect(assign).not.toHaveBeenCalled();

  reload.mockClear();
  stubFetch(403, '{"error":"no"}');
  await expect(getOverview()).rejects.toMatchObject({ status: 403 });
  expect(reload).not.toHaveBeenCalled();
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
  expect(onChange).toHaveBeenCalledTimes(1);
  stop();
  expect(es?.closed).toBe(true);
  es?.emit("change");
  expect(onChange).toHaveBeenCalledTimes(1);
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

import { act, fireEvent, render, screen } from "@testing-library/react";

import {
  addressUrl,
  Link,
  navigate,
  parseRoute,
  sep,
  usePageTitle,
  useRoute,
} from "./router";

afterEach(() => {
  window.history.replaceState(null, "", "/");
});

test("parses every route", () => {
  expect(parseRoute("/")).toEqual({ name: "overview" });
  const f = parseRoute("/findings/", "?level=now");
  expect(f.name === "findings" && f.query.get("level")).toBe("now");
  expect(parseRoute("/p/spring%20boot")).toEqual({
    name: "product",
    id: "spring boot",
  });
  expect(parseRoute("/v/CVE-2026-1")).toEqual({
    name: "vuln",
    id: "CVE-2026-1",
  });
  expect(parseRoute("/m/a.b")).toEqual({ name: "mute", token: "a.b" });
  expect(parseRoute("/hosts/")).toEqual({ name: "hosts" });
  expect(parseRoute("/h/web%201")).toEqual({ name: "host", id: "web 1" });
  expect(parseRoute("/software/")).toEqual({ name: "software" });
  expect(parseRoute("/network")).toEqual({ name: "network" });
  // As a push links it: the colons of IPv6 not encoded.
  expect(parseRoute("/a/2001:db8:40::-56")).toEqual({
    name: "address",
    subject: "2001:db8:40::/56",
  });
  for (const bad of ["/h/a/b", "/h/", "/a/", "/p/%E0%A4%A", "/nope"]) {
    expect(parseRoute(bad)).toEqual({ name: "notfound" });
  }
});

test.each([
  "198.51.100.80",
  "203.0.113.128/25",
  "2001:db8::1",
  "2001:db8::/32",
])("the page of %s round trips without a slash", (subject) => {
  const url = addressUrl(subject);
  expect(url).toMatch(/^\/a\/[^/]+$/);
  expect(url).not.toMatch(/%2f/i);
  expect(parseRoute(url)).toEqual({ name: "address", subject });
});

function Where() {
  const r = useRoute();
  usePageTitle(r.name === "findings" ? "Findings" : undefined);
  return <p>{r.name === "product" ? `product ${r.id}` : r.name}</p>;
}

test("useRoute follows navigate and the back button; the title follows", () => {
  render(<Where />);
  expect(screen.getByText("overview")).toBeInTheDocument();
  expect(document.title).toBe("Radar");
  act(() => navigate("/p/php"));
  expect(screen.getByText("product php")).toBeInTheDocument();
  act(() => navigate("/findings?level=now", { replace: true }));
  expect(window.location.search).toBe("?level=now");
  expect(document.title).toBe(`Radar${sep}Findings`);
  act(() => {
    window.history.replaceState(null, "", "/v/x");
    window.dispatchEvent(new PopStateEvent("popstate"));
  });
  expect(screen.getByText("vuln")).toBeInTheDocument();
});

test("Link takes plain left clicks only", () => {
  const onClick = vi.fn();
  render(
    <>
      <Link to="/findings" onClick={onClick}>
        go
      </Link>
      <Link to="/p/x" target="_blank">
        tab
      </Link>
    </>,
  );
  const a = screen.getByRole("link", { name: "go" });
  fireEvent.click(a, { metaKey: true });
  expect(window.location.pathname).toBe("/");
  fireEvent.click(a);
  expect(onClick).toHaveBeenCalledTimes(2);
  expect(window.location.pathname).toBe("/findings");
  fireEvent.click(screen.getByRole("link", { name: "tab" }));
  expect(window.location.pathname).toBe("/findings");
});

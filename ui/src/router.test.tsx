import { act, fireEvent, render, screen } from "@testing-library/react";

import {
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
  expect(f.name).toBe("findings");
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
  expect(parseRoute("/hosts")).toEqual({ name: "hosts" });
  expect(parseRoute("/hosts/")).toEqual({ name: "hosts" });
  expect(parseRoute("/h/web%201")).toEqual({ name: "host", id: "web 1" });
  expect(parseRoute("/h/a/b")).toEqual({ name: "notfound" });
  expect(parseRoute("/h/")).toEqual({ name: "notfound" });
  expect(parseRoute("/p/%E0%A4%A")).toEqual({ name: "notfound" });
  expect(parseRoute("/nope")).toEqual({ name: "notfound" });
  expect(parseRoute("/p/a/b")).toEqual({ name: "notfound" });
});

function Where() {
  const r = useRoute();
  return <p>{r.name === "product" ? `product ${r.id}` : r.name}</p>;
}

test("useRoute follows navigate and the back button", () => {
  render(<Where />);
  expect(screen.getByText("overview")).toBeInTheDocument();
  act(() => navigate("/p/php"));
  expect(screen.getByText("product php")).toBeInTheDocument();
  act(() => navigate("/findings?level=now", { replace: true }));
  expect(window.location.search).toBe("?level=now");
  expect(screen.getByText("findings")).toBeInTheDocument();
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
  expect(a).toHaveAttribute("href", "/findings");

  fireEvent.click(a, { metaKey: true });
  expect(window.location.pathname).toBe("/");

  fireEvent.click(a);
  expect(onClick).toHaveBeenCalledTimes(2);
  expect(window.location.pathname).toBe("/findings");

  fireEvent.click(screen.getByRole("link", { name: "tab" }));
  expect(window.location.pathname).toBe("/findings");
});

function Titled({ page }: { page?: string }) {
  usePageTitle(page);
  return null;
}

test("sets the page title with spaced middot", () => {
  const { rerender } = render(<Titled />);
  expect(document.title).toBe("Radar");
  rerender(<Titled page="Findings" />);
  expect(document.title).toBe(`Radar${sep}Findings`);
  expect(sep).toBe(" · ".replace(/ /g, String.fromCharCode(0x2002)));
});

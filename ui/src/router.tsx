// A small history router: the route is read from location, navigate pushes a
// history entry and tells the subscribers.
import {
  useEffect,
  useMemo,
  useSyncExternalStore,
  type AnchorHTMLAttributes,
  type MouseEvent,
} from "react";

export type Route =
  | { name: "overview" }
  | { name: "findings"; query: URLSearchParams }
  | { name: "product"; id: string }
  | { name: "vuln"; id: string }
  | { name: "mute"; token: string }
  | { name: "hosts" }
  | { name: "host"; id: string }
  | { name: "software" }
  | { name: "network" }
  | { name: "address"; subject: string }
  | { name: "notfound" };

const navEvent = "radar:navigate";

function decode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

// subjectPath writes an address or prefix for a path: a "-" stands for the "/"
// of a prefix, since proxies do not reliably pass an encoded slash on.
export function subjectPath(subject: string): string {
  return subject.replace("/", "-");
}

// subjectFromPath undoes subjectPath.
export function subjectFromPath(s: string): string {
  return s.replace("-", "/");
}

// parseRoute maps a path and query to a route.
export function parseRoute(pathname: string, search = ""): Route {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  if (path === "/") return { name: "overview" };
  if (path === "/findings") {
    return { name: "findings", query: new URLSearchParams(search) };
  }
  if (path === "/hosts") return { name: "hosts" };
  if (path === "/software") return { name: "software" };
  if (path === "/network") return { name: "network" };
  const m = /^\/(p|v|m|h|a)\/([^/]+)$/.exec(path);
  const value = m ? decode(m[2]) : null;
  if (!m || !value) return { name: "notfound" };
  switch (m[1]) {
    case "p":
      return { name: "product", id: value };
    case "v":
      return { name: "vuln", id: value };
    case "h":
      return { name: "host", id: value };
    case "a":
      return { name: "address", subject: subjectFromPath(value) };
    default:
      return { name: "mute", token: value };
  }
}

// hostUrl is a host's page.
export function hostUrl(name: string): string {
  return `/h/${encodeURIComponent(name)}`;
}

// addressUrl is the page of an address or prefix.
export function addressUrl(subject: string): string {
  return `/a/${encodeURIComponent(subjectPath(subject))}`;
}

// navigate moves to an in-app URL; replace swaps the current history entry.
export function navigate(to: string, opts: { replace?: boolean } = {}) {
  if (opts.replace) {
    window.history.replaceState(null, "", to);
  } else {
    window.history.pushState(null, "", to);
    window.scrollTo?.(0, 0);
  }
  window.dispatchEvent(new Event(navEvent));
}

function subscribe(onChange: () => void): () => void {
  window.addEventListener("popstate", onChange);
  window.addEventListener(navEvent, onChange);
  return () => {
    window.removeEventListener("popstate", onChange);
    window.removeEventListener(navEvent, onChange);
  };
}

function snapshot(): string {
  return window.location.pathname + window.location.search;
}

// useLocation is the current path and query; it changes on every navigation.
export function useLocation(): { pathname: string; search: string } {
  const href = useSyncExternalStore(subscribe, snapshot);
  return useMemo(() => {
    const i = href.indexOf("?");
    return i < 0
      ? { pathname: href, search: "" }
      : { pathname: href.slice(0, i), search: href.slice(i) };
  }, [href]);
}

export function useRoute(): Route {
  const { pathname, search } = useLocation();
  return useMemo(() => parseRoute(pathname, search), [pathname, search]);
}

// isPlainClick is an unmodified left click: the one the router takes over;
// the others (new tab, new window, download) stay with the browser.
export function isPlainClick(e: MouseEvent<Element>): boolean {
  return (
    e.button === 0 &&
    !e.defaultPrevented &&
    !e.metaKey &&
    !e.ctrlKey &&
    !e.shiftKey &&
    !e.altKey
  );
}

// sep is the middot between title parts, an en space on each side.
const ensp = String.fromCharCode(0x2002);
export const sep = `${ensp}·${ensp}`;

// usePageTitle sets the document title: "Radar", or "Radar · <page>".
export function usePageTitle(page?: string) {
  useEffect(() => {
    document.title = page ? `Radar${sep}${page}` : "Radar";
  }, [page]);
}

type LinkProps = Omit<AnchorHTMLAttributes<HTMLAnchorElement>, "href"> & {
  to: string;
};

// Link is a real anchor whose plain left clicks navigate inside the app.
export function Link({ to, onClick, target, ...rest }: LinkProps) {
  return (
    <a
      {...rest}
      href={to}
      target={target}
      onClick={(e) => {
        onClick?.(e);
        if (!isPlainClick(e) || (target && target !== "_self")) return;
        e.preventDefault();
        navigate(to);
      }}
    />
  );
}

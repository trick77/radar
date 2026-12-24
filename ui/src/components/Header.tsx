// The top bar: wordmark, nav, how fresh the data is, and who is signed in.
import type { Overview } from "../api/types";
import { Link, type Route } from "../router";
import { Dot } from "./Dot";
import { RelTime } from "./RelTime";

const nav = [
  { to: "/", label: "Overview", name: "overview" },
  { to: "/findings", label: "Findings", name: "findings" },
  { to: "/software", label: "Software", name: "software" },
  { to: "/network", label: "Network", name: "network" },
  { to: "/hosts", label: "Hosts", name: "hosts" },
] as const;

// section is the nav entry a route belongs to: a detail page sits under its
// list.
function section(route: Route): Route["name"] {
  switch (route.name) {
    case "host":
      return "hosts";
    case "product":
      return "software";
    case "address":
      return "network";
    default:
      return route.name;
  }
}

export function Header({
  route,
  overview,
  name,
}: {
  route: Route;
  overview: Overview | undefined;
  // name is who is signed in; unset while it loads or when it failed.
  name?: string;
}) {
  const sources = overview?.sources ?? [];
  const ok = sources.filter((s) => s.healthy).length;
  const failing = sources.length - ok;
  // The last answer of any source; generatedAt only says when the page's data
  // was put together.
  const checked = sources
    .map((x) => x.lastOk)
    .filter((x) => x !== null)
    .sort((a, b) => Date.parse(b) - Date.parse(a))[0];
  const active = section(route);
  return (
    <header className="top">
      <Link to="/" className="wordmark">
        Radar
      </Link>
      <nav className="nav" aria-label="Main">
        {nav.map((n) => {
          const on = active === n.name;
          return (
            <Link
              key={n.to}
              to={n.to}
              className={on ? "on" : undefined}
              aria-current={on ? "page" : undefined}
            >
              {n.label}
            </Link>
          );
        })}
      </nav>
      <div className="top-end">
        {overview && (
          <div className="meta">
            {checked && (
              <span>
                <Dot tone={failing > 0 ? "warn" : "ok"} />
                Checked <RelTime at={checked} />
              </span>
            )}
            {failing > 0 && (
              <span className="warn-t">
                {failing} of {sources.length} sources failing
              </span>
            )}
          </div>
        )}
        <div className="user">
          {name && (
            <span className="user-name" title={name}>
              {name}
            </span>
          )}
          {/* A form, not a link: POST /logout clears the session, a GET could
              be fired by a prefetch. A real post also signs out when the
              bundle is broken; the login page it lands on is server-rendered. */}
          <form method="post" action="/logout">
            <button type="submit" className="signout" aria-label="Sign out">
              Sign out
            </button>
          </form>
        </div>
      </div>
    </header>
  );
}

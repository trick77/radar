// The top bar: wordmark, nav, and how fresh the data is.
import type { Overview } from "../api/types";
import { Link, type Route } from "../router";
import { RelTime } from "./RelTime";

const nav = [
  { to: "/", label: "Overview", name: "overview" },
  { to: "/findings", label: "Findings", name: "findings" },
  { to: "/hosts", label: "Hosts", name: "hosts" },
] as const;

// section is the nav entry a route belongs to: a host's page sits under Hosts.
function section(route: Route): Route["name"] {
  return route.name === "host" ? "hosts" : route.name;
}

export function Header({
  route,
  overview,
}: {
  route: Route;
  overview: Overview | undefined;
}) {
  const sources = overview?.sources ?? [];
  const ok = sources.filter((s) => s.healthy).length;
  const health =
    sources.length === 0 ? "" : ok === sources.length ? "ok" : "warn";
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
      {overview && (
        <div className="meta">
          <span>
            updated <RelTime at={overview.generatedAt} />
          </span>
          {sources.length > 0 && (
            <span className="inline-flex items-center gap-1.5">
              <span className={`dot dot-${health}`} aria-hidden="true" />
              {ok} of {sources.length} sources ok
            </span>
          )}
        </div>
      )}
    </header>
  );
}

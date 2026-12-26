// Hosts: every enrolled host, whether its agent still reports, and how much of
// what it runs the watchlist claims.
import { getHosts } from "../api/client";
import type { HostRow, HostState } from "../api/types";
import { Cell } from "../components/Cell";
import { Dot } from "../components/Dot";
import { Empty, SkeletonRows } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { RelTime } from "../components/RelTime";
import { useApi } from "../data";
import { hostUrl, Link, sep, usePageTitle } from "../router";
import { rowClick } from "./Overview";

const dash = <span className="text-faint">{"—"}</span>;

// HostStateText says in words whether a host's agent still reports.
export function HostStateText({ state }: { state: HostState }) {
  switch (state) {
    case "ok":
      return (
        <span className="text-muted">
          <Dot tone="ok" />
          reporting
        </span>
      );
    case "stale":
    case "dropped":
      return (
        <span className="warn-t">
          <Dot tone="warn" />
          {state === "stale" ? "silent" : "dropped"}
        </span>
      );
    default:
      return (
        <span className="text-faint">
          <Dot />
          never reported
        </span>
      );
  }
}

// platform is os and arch, joined; "" when the agent sent neither.
export function platform(h: HostRow): string {
  return [h.os, h.arch].filter(Boolean).join(sep);
}

function HostRowView({ h }: { h: HostRow }) {
  const to = hostUrl(h.name);
  const os = platform(h);
  return (
    <tr className="go" onClick={rowClick(to)}>
      <Cell className="cell-head">
        <Link to={to}>{h.name}</Link>
        {h.reportedName && h.reportedName !== h.name && (
          <span className="l2">{h.reportedName}</span>
        )}
      </Cell>
      <Cell label="State">
        <HostStateText state={h.state} />
        {h.error && <span className="l2 warn-t">collection error</span>}
      </Cell>
      <Cell label="Last report" className="whitespace-nowrap">
        {h.lastSeen ? (
          <RelTime at={h.lastSeen} />
        ) : (
          <span className="text-faint">never</span>
        )}
      </Cell>
      <Cell label="Agent">
        {h.agentVersion ? <span className="ver">{h.agentVersion}</span> : dash}
      </Cell>
      <Cell label="OS">{os || dash}</Cell>
      <Cell label="Images">
        {h.images === 0 ? dash : `${h.assigned} of ${h.images} assigned`}
      </Cell>
    </tr>
  );
}

export function HostsPage() {
  usePageTitle("Hosts");
  const { data, error, reload } = useApi(getHosts, []);
  const hosts = data?.hosts;
  return (
    <>
      <h1 className="sr-only">Hosts</h1>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      <div className="panel">
        <table className="t t-cards">
          <thead>
            <tr>
              <th>Host</th>
              <th>State</th>
              <th>Last report</th>
              <th>Agent</th>
              <th>OS</th>
              <th>Images</th>
            </tr>
          </thead>
          <tbody>
            {hosts ? (
              hosts.map((h) => <HostRowView key={h.name} h={h} />)
            ) : (
              <SkeletonRows cols={6} rows={3} />
            )}
          </tbody>
        </table>
        {hosts && hosts.length === 0 && (
          <Empty>
            No hosts enrolled.{" "}
            <span className="code">{"radar host add <name>"}</span> on the
            server enrols one.
          </Empty>
        )}
      </div>
    </>
  );
}

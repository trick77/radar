import { fireEvent, render, screen, within } from "@testing-library/react";

import type { VersionRow, VulnRef } from "../api/types";
import { product, running } from "../test/fixtures";
import {
  compareWithRunning,
  groupVersions,
  type LineItem,
  VersionsTable,
} from "./VersionsTable";

const ensp = String.fromCharCode(0x2002);
const sep = `${ensp}·${ensp}`;

function v(version: string, over: Partial<VersionRow> = {}): VersionRow {
  return {
    version,
    line: version.split(".").slice(0, 2).join("."),
    published: "2026-10-01T12:00:00Z",
    running: false,
    hosts: 0,
    latest: false,
    latestInLine: false,
    checked: true,
    complete: true,
    affected: [],
    unknown: [],
    ...over,
  };
}

// shape writes items as "3.4.9" for a row and "[3.4.8 3.4.7]" for a gap,
// "older[…]" for the older releases.
function shape(items: LineItem[]): string[] {
  return items.map((it) =>
    it.kind === "row"
      ? it.row.version
      : `${it.older ? "older" : ""}[${it.rows.map((r) => r.version).join(" ")}]`,
  );
}

const vulns: Record<string, VulnRef> = {
  "CVE-1": { id: "CVE-1", summary: "Heap overflow", severity: "high" },
  "CVE-2": { id: "CVE-2", summary: "Path traversal", severity: "medium" },
  "GHSA-3": { id: "GHSA-3", summary: "Maybe bad", severity: "low" },
};

describe("groupVersions", () => {
  test("a version starting a new state shows, equal ones collapse", () => {
    const rows = [
      v("3.4.9", { latest: true, latestInLine: true }),
      v("3.4.8"),
      v("3.4.7"),
      v("3.4.6"),
      v("3.4.5", { affected: ["CVE-1"] }),
      v("3.4.4", { affected: ["CVE-1"] }),
      v("3.4.3", { affected: ["CVE-1"], running: true, hosts: 1 }),
      v("3.4.2", { affected: ["CVE-1", "CVE-2"] }),
      v("3.4.1", { affected: ["CVE-1", "CVE-2"] }),
    ];
    const g = groupVersions(rows);
    expect(g).toHaveLength(1);
    expect(g[0].line).toBe("3.4");
    expect(g[0].rows).toHaveLength(9);
    // 3.4.4 alone between 3.4.5 and the running 3.4.3 is a row, not a gap.
    expect(shape(g[0].items)).toEqual([
      "3.4.9",
      "[3.4.8 3.4.7 3.4.6]",
      "3.4.5",
      "3.4.4",
      "3.4.3",
      "older[3.4.2 3.4.1]",
    ]);
    const gap = g[0].items[1];
    expect(gap.kind === "gap" && gap.same?.version).toBe("3.4.9");
  });

  test("the oldest version of a line shows when it differs", () => {
    const g = groupVersions([
      v("5.1.3", { latest: true, latestInLine: true, affected: ["A", "B"] }),
      v("5.1.2", { affected: ["A", "B"] }),
      v("5.1.1", { affected: ["A", "B"] }),
      v("5.1.0", { affected: ["A", "B", "C"] }),
    ]);
    expect(shape(g[0].items)).toEqual(["5.1.3", "[5.1.2 5.1.1]", "5.1.0"]);

    const short = groupVersions([
      v("5.1.2", { latestInLine: true, affected: ["A", "B"] }),
      v("5.1.1", { affected: ["A", "B"] }),
      v("5.1.0", { affected: ["A", "B", "C"] }),
    ]);
    expect(shape(short[0].items)).toEqual(["5.1.2", "5.1.1", "5.1.0"]);
  });

  test("two lines, an unchecked row, a single older release", () => {
    const rows = [
      v("3.5.2", { latest: true, latestInLine: true }),
      v("3.5.1"),
      v("3.5.0", { checked: false }),
      v("3.4.3", { latestInLine: true, running: true }),
      v("3.4.2", { affected: ["CVE-1"] }),
    ];
    const g = groupVersions(rows);
    expect(g.map((x) => x.line)).toEqual(["3.5", "3.4"]);
    expect(shape(g[0].items)).toEqual(["3.5.2", "3.5.1", "3.5.0"]);
    expect(shape(g[1].items)).toEqual(["3.4.3", "older[3.4.2]"]);
  });

  test("a line without a running version has no older gap", () => {
    const g = groupVersions([
      v("4.0.2", { latest: true, latestInLine: true }),
      v("4.0.1"),
      v("4.0.0"),
    ]);
    expect(shape(g[0].items)).toEqual(["4.0.2", "[4.0.1 4.0.0]"]);
  });
});

describe("compareWithRunning", () => {
  const row = v("3.5.1", { affected: ["CVE-2", "CVE-9"] });

  test("against the only running version", () => {
    const r = v("3.4.0", { running: true, affected: ["CVE-1", "CVE-2"] });
    expect(compareWithRunning(row, [r])).toEqual({ fewer: 1, added: 1 });
  });

  test("two running in different lines: the one of the line", () => {
    const a = v("3.5.0", { running: true, affected: ["CVE-2", "CVE-9"] });
    const b = v("3.4.0", { running: true, affected: [] });
    expect(compareWithRunning(row, [a, b])).toEqual({ fewer: 0, added: 0 });
    // A row of a third line has no single running version to compare with.
    expect(compareWithRunning(v("3.6.0"), [a, b])).toBeNull();
  });

  test("two running in one line: none", () => {
    const a = v("3.5.0", { running: true });
    const b = v("3.5.0-rc1", { line: "3.5", running: true });
    expect(compareWithRunning(row, [a, b])).toBeNull();
  });

  test("nothing running: none", () => {
    expect(compareWithRunning(row, [])).toBeNull();
  });

  test("unverified ids do not count", () => {
    const r = v("3.4.0", { running: true, unknown: ["CVE-2"] });
    expect(compareWithRunning(v("3.4.1", { unknown: ["CVE-7"] }), [r])).toEqual(
      { fewer: 0, added: 0 },
    );
  });
});

describe("VersionsTable", () => {
  const rows = [
    v("3.5.2", {
      latest: true,
      latestInLine: true,
      affected: ["CVE-2"],
      unknown: ["GHSA-3"],
    }),
    v("3.5.1", { affected: ["CVE-2"] }),
    v("3.5.0", { affected: ["CVE-2"] }),
    v("3.4.9", { latestInLine: true }),
    v("3.4.8"),
    v("3.4.7"),
    v("3.4.6"),
    v("3.4.5", { affected: ["CVE-1"], running: true, hosts: 3 }),
    v("3.4.4", { affected: ["CVE-1"] }),
  ];

  test("heading, line headers, rows, comparison", () => {
    render(<VersionsTable product={product()} rows={rows} vulns={vulns} />);
    expect(screen.getByRole("heading", { name: /Versions/ })).toHaveTextContent(
      "7 newer releases checked",
    );

    const lines = document.querySelectorAll("tr.vline");
    expect(lines).toHaveLength(2);
    expect(lines[0].textContent).toBe(
      `3.5${sep}3 releases${sep}all with 1 known vulnerability`,
    );
    expect(lines[1].textContent).toBe(
      `3.4${sep}6 releases${sep}2 of 6 with known vulnerabilities${sep}your line`,
    );

    const yours = screen.getByText("3.4.5").closest("tr")!;
    expect(yours).toHaveClass("row-you");
    // Only the watchlist lists this version: no host count, no host line.
    expect(within(yours).getByText("in use · from watchlist")).toHaveClass(
      "pill",
    );
    expect(within(yours).queryByText(/host/)).toBeNull();
    expect(yours.querySelector(".l2")).toBeNull();
    expect(within(yours).getByText("yours")).toBeInTheDocument();

    const top = screen.getByText("3.5.2").closest("tr")!;
    expect(within(top).getByText("latest")).toHaveClass("pill", "plain");
    expect(within(top).getByText("latest in line")).toBeInTheDocument();
    expect(within(top).getByText("1 affected")).toHaveClass("warn-t");
    expect(within(top).getByText("1 unverified")).toHaveClass("text-muted");
    // 3.5 has no running version of its own: compared with the only one.
    expect(within(top).getByText("1 fewer")).toHaveClass("text-success");
    expect(within(top).getByText("1 new")).toHaveClass("warn-t");

    const clean = screen.getByText("3.4.9").closest("tr")!;
    expect(within(clean).getByText("no known vulnerabilities")).toHaveClass(
      "text-muted",
    );
    expect(within(clean).getByText("1 fewer")).toBeInTheDocument();
  });

  test("a version in use names the hosts running it", () => {
    render(
      <VersionsTable
        product={product()}
        rows={rows}
        vulns={vulns}
        hosts={[
          { name: "web1", version: "3.4.5", state: "ok" },
          { name: "db1", version: "3.4.5", state: "stale" },
          { name: "other", version: "3.5.2", state: "ok" },
        ]}
      />,
    );
    const yours = screen.getByText("3.4.5").closest("tr")!;
    // The row counts 3 hosts, but the named ones replace the count.
    const pill = within(yours).getByText(/^in use/);
    expect(pill).toHaveClass("pill");
    expect(pill).toHaveTextContent(/^in use$/);
    const web1 = within(yours).getByRole("link", { name: "web1" });
    expect(web1).toHaveAttribute("href", "/h/web1");
    expect(web1.closest(".l2")).toHaveTextContent(/^web1, db1$/);
    expect(within(yours).getByRole("link", { name: "db1" })).toHaveClass(
      "text-faint",
    );
    // A version nobody runs names no host, even when one reports it.
    expect(screen.queryByRole("link", { name: "other" })).toBeNull();
  });

  test("a dropped host is not named in the Versions table", () => {
    render(
      <VersionsTable
        product={product({
          running: [running({ version: "3.4.5", reported: true })],
        })}
        rows={rows}
        vulns={vulns}
        hosts={[
          { name: "web1", version: "3.4.5", state: "ok" },
          { name: "old1", version: "3.4.5", state: "dropped" },
        ]}
      />,
    );
    const yours = screen.getByText("3.4.5").closest("tr")!;
    expect(yours.querySelector(".l2")).toHaveTextContent(/^web1$/);
    expect(within(yours).queryByRole("link", { name: "old1" })).toBeNull();
  });

  test("a reported version without a named host claims no source", () => {
    render(
      <VersionsTable
        product={product({
          running: [running({ version: "3.4.5", reported: true })],
        })}
        rows={rows}
        vulns={vulns}
      />,
    );
    const yours = screen.getByText("3.4.5").closest("tr")!;
    expect(within(yours).getByText(/^in use/)).toHaveTextContent(/^in use$/);
  });

  test("a gap opens in place and closes again", () => {
    render(<VersionsTable product={product()} rows={rows} vulns={vulns} />);
    expect(screen.queryByText("3.4.8")).toBeNull();
    const gap = screen.getByRole("button", {
      name: "▸ 3.4.6 – 3.4.8 · 3 releases, same as 3.4.9 · no known vulnerabilities",
    });
    expect(gap).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(gap);
    expect(gap).toHaveAttribute("aria-expanded", "true");
    expect(gap).toHaveTextContent(/^▾/);
    // Inside, the rows stay newest first.
    const opened = screen
      .getAllByRole("row")
      .map((r) => r.querySelector(".cell-head .ver")?.textContent)
      .filter((t) => t === "3.4.8" || t === "3.4.7" || t === "3.4.6");
    expect(opened).toEqual(["3.4.8", "3.4.7", "3.4.6"]);
    fireEvent.click(gap);
    expect(screen.queryByText("3.4.8")).toBeNull();

    // The older releases stay a gap with one version; a lone hidden version
    // is a row.
    expect(
      screen.getByRole("button", { name: "▸ 1 older release (3.4.4)" }),
    ).toBeInTheDocument();
    expect(screen.getByText("3.5.0")).toBeInTheDocument();
    expect(document.querySelectorAll("tr.vgap")).toHaveLength(2);
    expect(screen.queryByText(/unchanged/)).toBeNull();
  });

  test("older releases read oldest first", () => {
    const r = [
      v("1.98.1", { latestInLine: true, running: true }),
      v("1.98.0"),
      v("1.97.9", { line: "1.98" }),
      v("1.97.6", { line: "1.98" }),
    ];
    render(<VersionsTable product={product()} rows={r} vulns={vulns} />);
    expect(
      screen.getByRole("button", {
        name: "▸ 3 older releases (1.97.6 – 1.98.0)",
      }),
    ).toBeInTheDocument();
  });

  test("a gap names what its versions have", () => {
    const r = [
      v("3.4.9", {
        latestInLine: true,
        affected: ["CVE-1"],
        unknown: ["GHSA-3"],
      }),
      v("3.4.8", { affected: ["CVE-1"], unknown: ["GHSA-3"] }),
      v("3.4.7", { affected: ["CVE-1"], unknown: ["GHSA-3"] }),
      v("3.4.6", { running: true }),
    ];
    render(<VersionsTable product={product()} rows={r} vulns={vulns} />);
    expect(
      screen.getByRole("button", {
        name: "▸ 3.4.7 – 3.4.8 · 2 releases, same as 3.4.9 · 1 affected each · 1 unverified each",
      }),
    ).toBeInTheDocument();
  });

  test("with only the product itself checked, none known says so", () => {
    const r = [
      v("4.0.2", { latest: true, latestInLine: true }),
      v("4.0.1"),
      v("4.0.0"),
      v("3.4.0", { running: true, affected: ["CVE-1"] }),
    ];
    render(
      <VersionsTable
        product={product({ name: "Spring Boot", checkScope: "self" })}
        rows={r}
        vulns={vulns}
      />,
    );
    expect(document.querySelectorAll("tr.vline")[0].textContent).toBe(
      `4.0${sep}3 releases${sep}none known in Spring Boot itself`,
    );
    expect(
      screen.getByRole("button", {
        name: "▸ 4.0.0 – 4.0.1 · 2 releases, same as 4.0.2 · none known in Spring Boot itself",
      }),
    ).toBeInTheDocument();
    const top = screen.getByText("4.0.2").closest("tr")!;
    expect(
      within(top).getByText("none known in Spring Boot itself"),
    ).toHaveClass("text-muted");
    const table = document.querySelector(".vtable") as HTMLElement;
    expect(within(table).queryByText(/no known vulnerabilities/)).toBeNull();
    expect(within(table).queryByText(/none with known/)).toBeNull();
  });

  test("the vuln list links each vuln and marks the new ones", () => {
    render(<VersionsTable product={product()} rows={rows} vulns={vulns} />);
    const top = screen.getByText("3.5.2").closest("tr")!;
    const btn = within(top).getByRole("button");
    expect(btn).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(btn);
    expect(btn).toHaveAttribute("aria-expanded", "true");

    const list = document.querySelector(".vlist")!;
    const items = within(list as HTMLElement).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    // Affected first, then unverified.
    const first = within(items[0]).getByRole("link", { name: "CVE-2" });
    expect(first).toHaveAttribute("href", "/v/CVE-2");
    expect(items[0]).toHaveTextContent("medium");
    expect(items[0]).toHaveTextContent("Path traversal");
    expect(within(items[0]).getByText("new")).toBeInTheDocument();
    expect(
      within(items[1]).getByRole("link", { name: "GHSA-3" }),
    ).toHaveAttribute("href", "/v/GHSA-3");
    expect(within(items[1]).getByText("unverified")).toBeInTheDocument();
    expect(within(items[1]).getByText("new")).toBeInTheDocument();

    fireEvent.click(btn);
    expect(document.querySelector(".vlist")).toBeNull();
  });

  test("the running version's own list marks nothing new", () => {
    render(<VersionsTable product={product()} rows={rows} vulns={vulns} />);
    const yours = screen.getByText("3.4.5").closest("tr")!;
    fireEvent.click(within(yours).getByRole("button", { name: "1 affected" }));
    expect(screen.getByRole("link", { name: "CVE-1" })).toBeInTheDocument();
    expect(screen.queryByText("new")).toBeNull();
  });

  test("footer: plain, self scope, not fully checked; unchecked rows", () => {
    const { unmount } = render(
      <VersionsTable product={product()} rows={rows} vulns={vulns} />,
    );
    const foot = document.querySelector(".vfoot")!;
    expect(foot).toHaveTextContent(
      'From the advisories Radar has stored. "No known" is not "safe": fresh releases have no advisories yet.',
    );
    expect(foot).not.toHaveTextContent("itself");
    expect(foot).not.toHaveTextContent("not fully checked");
    unmount();

    render(
      <VersionsTable
        product={product({ name: "Spring Boot", checkScope: "self" })}
        rows={[
          v("3.5.0", { latest: true, complete: false }),
          v("3.4.9", { checked: false }),
        ]}
        vulns={{}}
      />,
    );
    expect(document.querySelector(".vfoot")).toHaveTextContent(
      'Checked for Spring Boot itself; managed libraries are checked at your version only. Rows marked "not fully checked" wait for their advisory data.',
    );
    expect(
      screen.getByText("none known in Spring Boot itself (not fully checked)"),
    ).toBeInTheDocument();
    expect(screen.getByText("not checked")).toHaveClass("text-muted");
    // Nothing runs: every checked release counts.
    expect(screen.getByRole("heading")).toHaveTextContent("1 release checked");
    expect(document.querySelectorAll("tr.vline")[1]).toHaveTextContent(
      "not checked",
    );
  });

  test("no rows, nothing at all", () => {
    const { container } = render(
      <VersionsTable product={product()} rows={[]} vulns={{}} />,
    );
    expect(container).toBeEmptyDOMElement();
  });

  test("no checked row, nothing at all", () => {
    const { container } = render(
      <VersionsTable
        product={product()}
        rows={[
          v("7.1.6", { latest: true, checked: false, complete: false }),
          v("7.1.5", { running: true, checked: false, complete: false }),
        ]}
        vulns={{}}
      />,
    );
    expect(container).toBeEmptyDOMElement();
  });

  test("versions waiting for advisory data stay apart from checked ones", () => {
    const partial = { complete: false };
    const rows = [
      v("7.1.9", { latest: true, latestInLine: true }),
      v("7.1.8", partial),
      v("7.1.7", partial),
      v("7.1.6", partial),
      v("7.1.5", { running: true }),
      v("6.0.3", { latestInLine: true, affected: ["CVE-1"] }),
      v("6.0.2", { affected: ["CVE-1"], ...partial }),
      v("6.0.1", { affected: ["CVE-1"], ...partial }),
      v("6.0.0", { affected: ["CVE-1"], ...partial }),
    ];
    const g = groupVersions(rows);
    expect(shape(g[0].items)).toEqual([
      "7.1.9",
      "7.1.8",
      "[7.1.7 7.1.6]",
      "7.1.5",
    ]);
    expect(shape(g[1].items)).toEqual(["6.0.3", "6.0.2", "[6.0.1 6.0.0]"]);

    render(<VersionsTable product={product()} rows={rows} vulns={vulns} />);
    expect(
      screen.getByRole("button", {
        name: "▸ 7.1.6 – 7.1.7 · 2 releases, same as 7.1.8 · not fully checked",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", {
        name: "▸ 6.0.0 – 6.0.1 · 2 releases, same as 6.0.2 · 1 affected each, not fully checked",
      }),
    ).toBeInTheDocument();
    const lines = document.querySelectorAll("tr.vline");
    expect(lines[0].textContent).toBe(
      `7.1${sep}5 releases${sep}none with known vulnerabilities${sep}3 not fully checked${sep}your line`,
    );
    expect(lines[1].textContent).toBe(
      `6.0${sep}4 releases${sep}all with 1 known vulnerability${sep}3 not fully checked`,
    );
    expect(document.querySelector(".vfoot")).toHaveTextContent(
      'Rows marked "not fully checked" wait for their advisory data.',
    );
  });

  test("an unchecked running version is compared with nothing", () => {
    const yours = v("3.4.0", {
      running: true,
      checked: false,
      complete: false,
    });
    const top = v("3.5.0", { latest: true, affected: ["CVE-2"] });
    expect(compareWithRunning(top, [yours])).toBeNull();

    render(
      <VersionsTable product={product()} rows={[top, yours]} vulns={vulns} />,
    );
    const row = screen.getByText("3.5.0").closest("tr")!;
    const cells = row.querySelectorAll("td");
    expect(cells[3].textContent).toBe("");
    expect(cells[3]).not.toHaveAttribute("data-label");
    fireEvent.click(within(row).getByRole("button", { name: "1 affected" }));
    expect(screen.getByRole("link", { name: "CVE-2" })).toBeInTheDocument();
    expect(screen.queryByText("new")).toBeNull();
    // The unchecked row reads "not checked"; the footer sentence about rows
    // waiting for data is for checked ones only.
    expect(screen.getByText("not checked")).toBeInTheDocument();
    expect(document.querySelector(".vfoot")).not.toHaveTextContent(
      "not fully checked",
    );
  });
});

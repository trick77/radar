import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

import { setRunning } from "../api/client";
import type {
  ProductDetail,
  ProductRow,
  VersionRow,
  VulnRef,
} from "../api/types";
import { product, running } from "../test/fixtures";
import {
  compareWithRunning,
  groupVersions,
  type LineItem,
  VersionsTable,
} from "./VersionsTable";

vi.mock("../api/client", () => ({ setRunning: vi.fn() }));

const setRunningMock = vi.mocked(setRunning);

beforeEach(() => {
  setRunningMock.mockReset();
  setRunningMock.mockResolvedValue({} as ProductDetail);
});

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

const top = { latest: true, latestInLine: true };
const partial = { complete: false };

test.each<[string, VersionRow[], string[]]>([
  [
    // A new state shows, equal ones collapse into a gap; a lone version
    // between two shown ones is a row; below the running one sits "older".
    "collapse and older",
    [
      v("3.4.9", top),
      v("3.4.8"),
      v("3.4.7"),
      v("3.4.6"),
      v("3.4.5", { affected: ["CVE-1"] }),
      v("3.4.4", { affected: ["CVE-1"] }),
      v("3.4.3", { affected: ["CVE-1"], running: true }),
      v("3.4.2", { affected: ["CVE-1", "CVE-2"] }),
      v("3.4.1", { affected: ["CVE-1", "CVE-2"] }),
    ],
    [
      "3.4.9",
      "[3.4.8 3.4.7 3.4.6]",
      "3.4.5",
      "3.4.4",
      "3.4.3",
      "older[3.4.2 3.4.1]",
    ],
  ],
  [
    "the oldest version shows when it differs",
    [
      v("5.1.3", { ...top, affected: ["A"] }),
      v("5.1.2", { affected: ["A"] }),
      v("5.1.1", { affected: ["A"] }),
      v("5.1.0", { affected: ["A", "C"] }),
    ],
    ["5.1.3", "[5.1.2 5.1.1]", "5.1.0"],
  ],
  [
    "waiting for advisory data stays apart from checked",
    [
      v("7.1.9", top),
      v("7.1.8", partial),
      v("7.1.7", partial),
      v("7.1.6", partial),
      v("7.1.5", { running: true }),
    ],
    ["7.1.9", "7.1.8", "[7.1.7 7.1.6]", "7.1.5"],
  ],
])("groupVersions: %s", (_, rows, want) => {
  const g = groupVersions(rows);
  expect(g).toHaveLength(1);
  expect(shape(g[0].items)).toEqual(want);
});

test("groupVersions splits by line", () => {
  const g = groupVersions([
    v("3.5.2", top),
    v("3.4.3", { latestInLine: true }),
  ]);
  expect(g.map((x) => x.line)).toEqual(["3.5", "3.4"]);
});

describe("compareWithRunning", () => {
  const row = v("3.5.1", { affected: ["CVE-2", "CVE-9"] });
  const run = (version: string, over: Partial<VersionRow> = {}) =>
    v(version, { running: true, ...over });

  test.each<[string, VersionRow, VersionRow[], unknown]>([
    [
      "the only running version",
      row,
      [run("3.4.0", { affected: ["CVE-1", "CVE-2"] })],
      { fewer: 1, added: 1 },
    ],
    [
      "the one of its line",
      row,
      [run("3.5.0", { affected: ["CVE-2", "CVE-9"] }), run("3.4.0")],
      { fewer: 0, added: 0 },
    ],
    ["a third line: none", v("3.6.0"), [run("3.5.0"), run("3.4.0")], null],
    [
      "two in one line: none",
      row,
      [run("3.5.0"), run("3.5.0-rc1", { line: "3.5" })],
      null,
    ],
    ["nothing running: none", row, [], null],
    [
      "unverified ids do not count",
      v("3.4.1", { unknown: ["CVE-7"] }),
      [run("3.4.0", { unknown: ["CVE-2"] })],
      { fewer: 0, added: 0 },
    ],
    [
      "an unchecked running version: none",
      row,
      [run("3.4.0", { checked: false, complete: false })],
      null,
    ],
  ])("%s", (_, r, running, want) => {
    expect(compareWithRunning(r, running)).toEqual(want);
  });
});

describe("VersionsTable", () => {
  const rows = [
    v("3.5.2", { ...top, affected: ["CVE-2"], unknown: ["GHSA-3"] }),
    v("3.5.1", { affected: ["CVE-2"] }),
    v("3.5.0", { affected: ["CVE-2"] }),
    v("3.4.9", { latestInLine: true }),
    v("3.4.8"),
    v("3.4.7"),
    v("3.4.6"),
    v("3.4.5", { affected: ["CVE-1"], running: true, hosts: 3 }),
    v("3.4.4", { affected: ["CVE-1"] }),
  ];

  test("heading, line headers, rows, comparison, hosts", () => {
    render(
      <VersionsTable
        product={product()}
        rows={rows}
        vulns={vulns}
        hosts={[
          { name: "web1", version: "3.4.5", state: "ok" },
          { name: "old1", version: "3.4.5", state: "dropped" },
        ]}
      />,
    );
    expect(screen.getByRole("heading", { name: /Versions/ })).toHaveTextContent(
      "7 newer releases checked",
    );
    const lines = document.querySelectorAll("tr.vline");
    expect(lines[0].textContent).toBe(
      `3.5${sep}3 releases${sep}all with 1 known vulnerability`,
    );
    expect(lines[1].textContent).toBe(
      `3.4${sep}6 releases${sep}2 of 6 with known vulnerabilities${sep}your line`,
    );

    // The named hosts replace the stored count; a dropped one is not named.
    const yours = screen.getByText("3.4.5").closest("tr")!;
    expect(yours).toHaveClass("row-you");
    expect(within(yours).getByText(/^in use/)).toHaveTextContent(/^in use$/);
    expect(yours.querySelector(".l2")).toHaveTextContent(/^web1$/);
    expect(within(yours).queryByRole("link", { name: "old1" })).toBeNull();

    const latest = screen.getByText("3.5.2").closest("tr")!;
    expect(within(latest).getByText("1 affected")).toHaveClass("warn-t");
    expect(within(latest).getByText("1 unverified")).toBeInTheDocument();
    expect(within(latest).getByText("1 fewer")).toHaveClass("text-success");
    expect(within(latest).getByText("1 new")).toHaveClass("warn-t");
  });

  test("a gap opens in place and closes again", () => {
    render(<VersionsTable product={product()} rows={rows} vulns={vulns} />);
    expect(screen.queryByText("3.4.8")).toBeNull();
    const gap = screen.getByRole("button", {
      name: "▸ 3.4.6 – 3.4.8 · 3 releases, same as 3.4.9 · no known vulnerabilities",
    });
    fireEvent.click(gap);
    expect(gap).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("3.4.8")).toBeInTheDocument();
    fireEvent.click(gap);
    expect(screen.queryByText("3.4.8")).toBeNull();
    expect(
      screen.getByRole("button", { name: "▸ 1 older release (3.4.4)" }),
    ).toBeInTheDocument();
  });

  test("the vuln list links each vuln and marks the new ones", () => {
    render(<VersionsTable product={product()} rows={rows} vulns={vulns} />);
    const latest = screen.getByText("3.5.2").closest("tr")!;
    fireEvent.click(within(latest).getByRole("button", { name: /affected/ }));
    const items = within(
      document.querySelector(".vlist") as HTMLElement,
    ).getAllByRole("listitem");
    // Affected first, then unverified.
    expect(
      within(items[0]).getByRole("link", { name: "CVE-2" }),
    ).toHaveAttribute("href", "/v/CVE-2");
    expect(within(items[0]).getByText("new")).toBeInTheDocument();
    expect(within(items[1]).getByText("unverified")).toBeInTheDocument();
  });

  test("with only the product itself checked, none known says so", () => {
    render(
      <VersionsTable
        product={product({ name: "Spring Boot", checkScope: "self" })}
        rows={[
          v("4.0.2", top),
          v("3.4.0", { running: true, affected: ["CVE-1"] }),
        ]}
        vulns={vulns}
      />,
    );
    expect(
      screen.getByText("none known in Spring Boot itself", {
        selector: "td *",
      }),
    ).toBeInTheDocument();
    expect(document.querySelector(".vfoot")).toHaveTextContent(
      "Checked for Spring Boot itself; managed libraries are checked at your version only.",
    );
  });

  describe("what runs is set per release", () => {
    const two = [v("3.5.2", top), v("3.4.5", { running: true })];
    const show = (over: Partial<ProductRow>, rs = two) => {
      const onDone = vi.fn();
      render(
        <VersionsTable
          product={product(over)}
          rows={rs}
          vulns={{}}
          onDone={onDone}
        />,
      );
      return onDone;
    };
    const manual = running({ version: "3.4.5" });
    const agent = running({ version: "3.4.5", manual: false, reported: true });
    const inRow = (version: string) =>
      within(screen.getByText(version).closest("tr")!);
    const buttons = (version: string) =>
      inRow(version)
        .queryAllByRole("button")
        .map((b) => b.textContent);
    const press = (version: string, name: string) =>
      fireEvent.click(inRow(version).getByRole("button", { name }));

    test("replace the version set by hand", async () => {
      const onDone = show({ running: [manual] });
      expect(inRow("3.4.5").getByText(/^in use/)).toHaveTextContent(
        "in use · set by hand",
      );
      press("3.5.2", "Set as running");
      expect(buttons("3.5.2")).toEqual(["Replace 3.4.5", "Add", "Cancel"]);
      press("3.5.2", "Replace 3.4.5");
      await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1));
      expect(setRunningMock.mock.calls).toEqual([["php", "3.4.5", "3.5.2"]]);
    });

    test("replace says when a host still reports the old version", () => {
      show({ running: [{ ...manual, reported: true }] });
      press("3.5.2", "Set as running");
      expect(
        inRow("3.5.2").getByRole("button", { name: "Replace 3.4.5" }),
      ).toHaveAttribute(
        "title",
        "Also running 3.5.2? A host still reports 3.4.5.",
      );
    });

    test("a choice per version set by hand, none for an agent's", () => {
      show({
        running: [
          manual,
          running({ version: "3.3.1" }),
          { ...agent, version: "3.2.1" },
        ],
      });
      press("3.5.2", "Set as running");
      expect(buttons("3.5.2")).toEqual([
        "Replace 3.4.5",
        "Replace 3.3.1",
        "Add",
        "Cancel",
      ]);
    });

    test("only an agent's version: it can be added to, not removed", async () => {
      const onDone = show({ running: [agent] });
      expect(inRow("3.4.5").getByText(/^in use/)).toHaveTextContent(/^in use$/);
      expect(buttons("3.4.5")).toEqual([]);
      press("3.5.2", "Set as running");
      expect(
        inRow("3.5.2").getByText("Also running 3.5.2?"),
      ).toBeInTheDocument();
      press("3.5.2", "Yes");
      await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1));
      expect(setRunningMock.mock.calls).toEqual([["php", "", "3.5.2"]]);
    });

    test("nothing running yet", () => {
      show({ running: [] }, [v("3.5.2", top)]);
      press("3.5.2", "Set as running");
      expect(
        inRow("3.5.2").getByText("Now running 3.5.2?"),
      ).toBeInTheDocument();
    });

    test.each([
      ["only set by hand", false, "Stop tracking 3.4.5?"],
      [
        "also reported by a host",
        true,
        "Remove the entry set by hand? A host still reports 3.4.5.",
      ],
    ])("remove a version %s", async (_, reported, question) => {
      const onDone = show({ running: [{ ...manual, reported }] });
      press("3.4.5", "Remove");
      expect(inRow("3.4.5").getByText(question)).toBeInTheDocument();
      press("3.4.5", "Yes");
      await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1));
      expect(setRunningMock.mock.calls).toEqual([["php", "3.4.5", ""]]);
    });

    test("an own image offers nothing", () => {
      show({ origin: "image", running: [manual] });
      expect(screen.queryAllByRole("button")).toHaveLength(0);
    });
  });

  test("no checked row, nothing at all", () => {
    const { container } = render(
      <VersionsTable
        product={product()}
        rows={[v("7.1.6", { latest: true, checked: false, complete: false })]}
        vulns={{}}
      />,
    );
    expect(container).toBeEmptyDOMElement();
  });
});

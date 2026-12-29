// The measures of the overview at the last visit: its placeholder takes them, so
// nothing moves when the answer comes.
const key = "radar.overview";

// Measures has the height of every row, so a list also says how many there are.
// A row's height depends on how its text wraps: the heights hold at width only,
// the numbers of rows anywhere. null is a part that was not there.
export type Measures = {
  width: number;
  title: number;
  lead: number | null;
  // none is the note that stands in for the actions.
  none: number | null;
  actions: number[];
  // figures is the row of tiles, a line below a figure may wrap.
  figures: number;
  // products is how many squares there are, they wrap by themselves.
  products: number;
  stand: number[];
  unread: number | null;
  state: number;
  addr: number[];
  // addrIps is how many lines of addresses each of them has, no height.
  addrIps: number[];
  feeds: number | null;
  changes: number[];
};

const rows = (n: number) => Array.from({ length: n }, () => 0);

// defaults are for a first visit; no page has their width.
const defaults: Measures = {
  width: 0,
  title: 0,
  lead: 0,
  none: null,
  actions: rows(3),
  figures: 0,
  products: 24,
  stand: rows(5),
  unread: null,
  state: 0,
  addr: rows(8),
  addrIps: rows(8),
  feeds: 0,
  changes: rows(8),
};

const pageWidth = () => document.documentElement.clientWidth;

const isSize = (v: unknown) => typeof v === "number" && v >= 0 && v < 10_000;
const isSizes = (v: unknown) =>
  Array.isArray(v) && v.length < 1000 && v.every(isSize);

const checks: Record<keyof Measures, (v: unknown) => boolean> = {
  width: isSize,
  title: isSize,
  lead: (v) => v === null || isSize(v),
  none: (v) => v === null || isSize(v),
  actions: isSizes,
  figures: isSize,
  products: (v) => isSize(v) && Number.isInteger(v),
  stand: isSizes,
  unread: (v) => v === null || isSize(v),
  state: isSize,
  addr: isSizes,
  addrIps: (v) => isSizes(v) && (v as number[]).every(Number.isInteger),
  feeds: (v) => v === null || isSize(v),
  changes: isSizes,
};

function isMeasures(v: unknown): v is Measures {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  return Object.entries(checks).every(([k, ok]) => ok(o[k]));
}

// readMeasures also says whether the heights hold at the width of this page.
export function readMeasures(): { m: Measures; exact: boolean } {
  try {
    const m: unknown = JSON.parse(localStorage.getItem(key) ?? "null");
    if (isMeasures(m)) return { m, exact: m.width === pageWidth() };
  } catch {
    // No storage or not our JSON: the defaults.
  }
  return { m: defaults, exact: false };
}

const software = '[aria-label="Software"]';
const network = '[aria-label="Network"]';

// saveMeasures reads them off the loaded page.
export function saveMeasures(page: HTMLElement) {
  const height = (el: Element) => el.getBoundingClientRect().height;
  const all = (sel: string) => [...page.querySelectorAll(sel)].map(height);
  const one = (sel: string) => all(sel)[0] ?? null;
  const m: Measures = {
    width: pageWidth(),
    title: one(".title") ?? 0,
    lead: one(".lead"),
    none: one(".actions-none"),
    actions: all(".actions > li"),
    figures: one(".figs") ?? 0,
    products: page.querySelectorAll(`${software} .cells > *`).length,
    stand: all(".stand > li"),
    unread: one(`${software} .stand-note`),
    state: one(`${network} .state`) ?? 0,
    addr: all(".addr > li"),
    addrIps: [...page.querySelectorAll(".addr > li")].map(
      (li) => li.querySelectorAll(".addr-ips > li").length,
    ),
    feeds: one(`${network} .stand-note`),
    changes: all(".changes > li"),
  };
  try {
    localStorage.setItem(key, JSON.stringify(m));
  } catch {
    // No storage: the placeholder keeps its defaults.
  }
}

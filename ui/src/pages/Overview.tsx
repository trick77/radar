// The overview is a briefing: what to do first, then how every product and every
// watched address stands, then what changed. All of it comes with one answer,
// and the placeholder has its measures, so nothing moves once the page is there.
import {
  type CSSProperties,
  Fragment,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";

import type {
  Action,
  ActivityRow,
  ListingRow,
  NewestFinding,
  Overview,
  ProductRow,
  RunningRow,
  WatchedAddress,
  WatchedRow,
} from "../api/types";
import { Dot } from "../components/Dot";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { actions } from "../components/LevelBadge";
import { feedName, feedsText } from "../components/Listing";
import {
  age,
  formatDateTime,
  RelTime,
  span,
  useNow,
} from "../components/RelTime";
import { isExploit, triggerText, Unverified } from "../components/SignalChips";
import { Bone } from "../components/StatTile";
import { noFixWords } from "../components/Upgrade";
import type { ApiState } from "../data";
import { Link, usePageTitle } from "../router";
import { KeyFigures, type Oldest } from "./KeyFigures";
import { readMeasures, saveMeasures } from "./overviewMeasures";
import {
  beingChecked,
  clip,
  closesText,
  findingsStale,
  names,
  scanIncomplete,
  shieldTitle,
} from "./Software";

// The other pages and components import these from here.
export {
  beingChecked,
  clip,
  rowClick,
  scanIncomplete,
  scanNotes,
} from "./Software";

const productUrl = (id: string) => `/p/${encodeURIComponent(id)}`;
const vulnUrl = (id: string) => `/v/${encodeURIComponent(id)}`;

function halfChecked(p: ProductRow): boolean {
  return !p.baselined || beingChecked(p) || scanIncomplete(p);
}

const count = (n: number, one: string, many: string) =>
  `${n} ${n === 1 ? one : many}`;

const isAre = (n: number) => (n === 1 ? "is" : "are");

// Listed joins what it is given with commas.
function Listed({ of }: { of: { key: string; node: ReactNode }[] }) {
  return of.map(({ key, node }, i) => (
    <Fragment key={key}>
      {i > 0 && ", "}
      {node}
    </Fragment>
  ));
}

type Item = { urgent: boolean; since: string } & (
  | { product: ProductRow; due: NewestFinding }
  | { product: ProductRow; shield: NewestFinding }
  | { listing: ListingRow }
);

// needsAction is a row per product to upgrade, per product to shield and per
// listing, without what is muted, now before soon, the newest first. A shield
// and a listing count as now.
function needsAction(o: Overview): Item[] {
  const items: Item[] = [];
  for (const product of o.products) {
    // The exposure starts where the finding of an earlier version did.
    const since = (f: NewestFinding) =>
      (o.exposure[product.id] ?? []).find(
        (r) => r.to === null && r.vulnId === f.vulnId,
      )?.from ?? f.firstSeen;
    const { due, shield } = product;
    if (due?.level === "now" || due?.level === "soon")
      items.push({
        urgent: due.level === "now",
        since: since(due),
        product,
        due,
      });
    if (shield)
      items.push({ urgent: true, since: since(shield), product, shield });
  }
  for (const l of o.network.listings) {
    if (!l.muted) items.push({ urgent: true, since: l.firstSeen, listing: l });
  }
  return items.sort(
    (a, b) =>
      Number(b.urgent) - Number(a.urgent) || b.since.localeCompare(a.since),
  );
}

function ProductLink({ p }: { p: ProductRow }) {
  return <Link to={productUrl(p.id)}>{p.name}</Link>;
}

// Runs says which versions run, on how many hosts where hosts report them.
function Runs({ rows }: { rows: RunningRow[] }) {
  if (rows.length === 0) return null;
  return (
    <>
      Runs{" "}
      <Listed
        of={rows.map((r) => ({
          key: r.version,
          node: (
            <>
              <span className="ver">{r.version}</span>
              {r.hosts > 0 && ` on ${count(r.hosts, "host", "hosts")}`}
            </>
          ),
        }))}
      />
    </>
  );
}

// What is something to do and what is worth knowing about it.
type What = { main: ReactNode; sub: ReactNode };

// dueUpgrades has one per running version that has an upgrade at least as urgent
// as level. An upgrade's own level counts muted findings too. libs is to update
// libraries, not the product.
function dueUpgrades(p: ProductRow, level: Action) {
  return p.running.flatMap((r) => {
    const u = r.upgrade;
    return u && actions.indexOf(u.level) <= actions.indexOf(level)
      ? [{ r, u, libs: u.version === "" || u.componentsFirst }]
      : [];
  });
}

// upgrades is what to install for a product.
function upgrades(p: ProductRow, level: Action): What[] {
  const due = dueUpgrades(p, level);
  if (due.length === 0)
    return [
      {
        main: `No upgrade known yet for ${p.name}`,
        sub: findingsStale(p)
          ? "The running version is being checked"
          : "No release with the fix known",
      },
    ];
  return due.map(({ r, u, libs }) => ({
    main: libs ? (
      <>
        Update <span className="ver">{names(u.components)}</span> in {p.name}
      </>
    ) : p.origin === "image" ? (
      <>
        Deploy {p.name} <span className="ver">{u.version}</span>
      </>
    ) : (
      <>
        Upgrade {p.name} to <span className="ver">{u.version}</span>
      </>
    ),
    sub: (
      <>
        <Runs rows={[r]} />
        {!libs && `, ${closesText(u).replace(/^C/, "c")}`}
      </>
    ),
  }));
}

// inShort is an action in a few words, its first upgrade if there are several.
function inShort(i: Item): string {
  if ("listing" in i) return `${i.listing.subject}, check the host`;
  const { name } = i.product;
  if ("shield" in i)
    return i.shield.component
      ? `${name}, check whether it uses ${i.shield.component}`
      : `${name}, take offline or shield`;
  const [first] = dueUpgrades(i.product, i.due.level);
  if (!first) return `${name}, no upgrade known yet`;
  if (first.libs) return `${name}, update ${names(first.u.components, 1)}`;
  return i.product.origin === "image"
    ? `${name}, deploy ${first.u.version}`
    : `${name}, upgrade to ${first.u.version}`;
}

function oldestOf(items: Item[]): Oldest | undefined {
  if (items.length === 0) return undefined;
  const oldest = items.reduce((a, b) => (b.since < a.since ? b : a));
  return { since: oldest.since, what: inShort(oldest) };
}

// shielding is what is left to do when no release fixes what is exploited.
function shielding(p: ProductRow, f: NewestFinding): What {
  const why = f.nofixReason && f.nofixReason !== "unknown";
  return {
    main: shieldTitle(p, f),
    sub: (
      <>
        <Runs rows={p.running} />
        {p.running.length > 0 && ". "}
        {findingsStale(p)
          ? "The running version is being checked"
          : `No release fixes it yet${why ? `: ${noFixWords(f.nofixReason, f.fixedIn, f.nofixRelease, f.upstream).sub}` : ""}`}
      </>
    ),
  };
}

// ActionRow is one link as a whole: the first thing to do is the anchor and
// spans the row. A placeholder has none.
function ActionRow({
  to,
  namedBy,
  tone,
  mark,
  what,
  why,
  since,
  style,
}: {
  to?: string;
  // namedBy is the element whose text belongs to the link's name too.
  namedBy?: string;
  tone?: "now" | "soon";
  mark: ReactNode;
  what: What[];
  why: ReactNode;
  since?: string;
  style?: CSSProperties;
}) {
  const now = useNow();
  const id = useId();
  return (
    <li className={to && "go"} style={style}>
      <div className={tone ? `act-mark act-${tone}` : "act-mark"}>{mark}</div>
      <div className="act-do">
        {what.map(({ main, sub }, i) => (
          <div key={i}>
            {to && i === 0 ? (
              <Link
                to={to}
                id={id}
                className="go-link"
                aria-labelledby={namedBy && `${id} ${namedBy}`}
              >
                {main}
              </Link>
            ) : (
              main
            )}
            <span className="l2">{sub}</span>
          </div>
        ))}
      </div>
      <div className="act-why">{why}</div>
      <div className="act-age">{since && `open ${age(since, now)}`}</div>
    </li>
  );
}

function FindingWhy({ f, id }: { f: NewestFinding; id: string }) {
  const triggers = triggerText(f.triggers);
  const vuln = (
    <span id={id} className="ver">
      {f.vulnId}
    </span>
  );
  // Without a summary the ID stands in for it, not below it again.
  const more = [
    f.summary && vuln,
    triggers,
    f.verdict === "unknown" && <Unverified />,
  ].filter(Boolean);
  return (
    <>
      {f.summary ? clip(f.summary, 90) : vuln}
      <span className="l2">
        {more.map((part, i) => (
          <Fragment key={i}>
            {i > 0 && ", "}
            {part}
          </Fragment>
        ))}
      </span>
    </>
  );
}

function Todo({ item: i }: { item: Item }) {
  const vuln = useId();
  if ("listing" in i) {
    const l = i.listing;
    const feeds = feedsText(l);
    return (
      <ActionRow
        to="/network"
        tone="now"
        mark="Listed"
        what={[
          {
            main: (
              <>
                Check the host behind <span className="ver">{l.subject}</span>
              </>
            ),
            sub: l.names.join(", "),
          },
        ]}
        why={feeds.charAt(0).toUpperCase() + feeds.slice(1)}
        since={i.since}
      />
    );
  }
  const f = "shield" in i ? i.shield : i.due;
  const row = {
    to: vulnUrl(f.vulnId),
    namedBy: vuln,
    why: <FindingWhy f={f} id={vuln} />,
    since: i.since,
  };
  if ("shield" in i)
    return (
      <ActionRow
        {...row}
        tone="now"
        mark="No fix"
        what={[shielding(i.product, f)]}
      />
    );
  return (
    <ActionRow
      {...row}
      tone={i.urgent ? "now" : "soon"}
      mark={i.urgent ? "Now" : "Soon"}
      what={upgrades(i.product, f.level)}
    />
  );
}

const itemKey = (i: Item) =>
  "listing" in i
    ? `l${i.listing.id}`
    : `${"shield" in i ? "s" : "p"}${i.product.id}`;

// unverified is a nofix whose exploit is known, but not whether the running
// version is affected.
type Standing = Action | "unverified" | "clear";

const standings: Standing[] = [
  "now",
  "soon",
  "unverified",
  "nofix",
  "watch",
  "clear",
];

// standingWords are said of one product and of several.
const standingWords: Record<Standing, [string, string]> = {
  now: ["needs action now", "need action now"],
  soon: ["needs action soon", "need action soon"],
  unverified: [
    "waits for a fix, exploit known, unverified",
    "wait for a fix, exploit known, unverified",
  ],
  nofix: [
    "waits for a fix, no exploit known",
    "wait for a fix, no exploit known",
  ],
  watch: ["to watch", "to watch"],
  clear: ["clear", "clear"],
};

// standingOf is how a product stands by what is not muted: a product to shield
// needs action now, whatever else is due. The hub puts an exploited finding
// before the others without a fix, so due is one if there is any; it is due and
// not shield only when it is unverified.
function standingOf(p: ProductRow): Standing {
  if (p.shield) return "now";
  if (p.due?.level === "nofix" && p.due.triggers.some(isExploit))
    return "unverified";
  return p.due?.level ?? "clear";
}

// Square is a state as a colour; the words are beside it or in its title.
function Square({ tone }: { tone: Standing | WatchedRow["standing"] }) {
  const as = tone === "unverified" ? "nofix" : tone;
  return <i className={`sq sq-${as}`} aria-hidden="true" />;
}

function Cell({
  to,
  tone,
  text,
}: {
  to: string;
  tone: Standing | WatchedRow["standing"];
  text: string;
}) {
  return (
    <Link to={to} title={text} aria-label={text}>
      <Square tone={tone} />
    </Link>
  );
}

function Software({ products }: { products: ProductRow[] }) {
  const groups = standings
    .map((s) => ({ s, of: products.filter((p) => standingOf(p) === s) }))
    .filter((g) => g.of.length > 0);
  const unread = products.filter(halfChecked);
  return (
    <section aria-label="Software">
      <h2 className="h2 h2-line">
        Software <small>{count(products.length, "product", "products")}</small>
      </h2>
      {products.length === 0 && (
        <p className="state">Nothing on the watchlist.</p>
      )}
      <div className="cells">
        {groups.flatMap(({ s, of }) =>
          of.map((p) => (
            <Cell
              key={p.id}
              to={productUrl(p.id)}
              tone={s}
              text={`${p.name}: ${s === "clear" && halfChecked(p) ? "nothing found so far" : standingWords[s][0]}`}
            />
          )),
        )}
      </div>
      <ul className="plainlist stand">
        {groups.map(({ s, of }) => (
          <li key={s}>
            <Square tone={s} />
            <b>{of.length}</b>
            <span>{standingWords[s][of.length === 1 ? 0 : 1]}</span>
            <span className="stand-names">
              {s === "clear" ? (
                <Link to="/software">All software</Link>
              ) : (
                <Listed
                  of={of.map((p) => ({
                    key: p.id,
                    node: <ProductLink p={p} />,
                  }))}
                />
              )}
            </span>
          </li>
        ))}
      </ul>
      {unread.length > 0 && (
        <p className="stand-note">
          {unread.length} {isAre(unread.length)} not fully checked yet:{" "}
          <Listed
            of={unread.map((p) => ({ key: p.id, node: <b>{p.name}</b> }))}
          />
        </p>
      )}
    </section>
  );
}

function watchedText(w: Pick<WatchedRow, "standing" | "feeds">): string {
  switch (w.standing) {
    case "listed":
      return `on ${count(w.feeds, "feed", "feeds")}`;
    case "unchecked":
      return "not checked yet";
    default:
      return w.standing;
  }
}

// linesMax is how many lines the addresses of a domain take at most.
const linesMax = 5;

const isV6 = (a: WatchedAddress) => a.address.includes(":");

// Addresses are what a domain leads to, in the hub's order. Of too many the last
// line says how many more there are, none of them listed while a clean one shows.
// The hub sends IPv4 first, so one line is kept for an IPv6 the cut would hide.
// Only what the domain's own line does not say is said of an address.
function Addresses({ w }: { w: WatchedRow }) {
  const all = w.addresses;
  if (all.length === 0) return null;
  const room = all.length > linesMax ? linesMax - 1 : all.length;
  const loudFirst = [
    ...all.filter((a) => a.standing === "listed"),
    ...all.filter((a) => a.standing !== "listed"),
  ];
  const shown = loudFirst.slice(0, room);
  const v6 = loudFirst.find(isV6);
  if (
    v6 &&
    !shown.some(isV6) &&
    (v6.standing === "listed" || shown[room - 1].standing !== "listed")
  )
    shown[room - 1] = v6;
  const kept = new Set(shown);
  return (
    <ul className="plainlist addr-ips">
      {all
        .filter((a) => kept.has(a))
        .map((a) => (
          <li key={a.address}>
            <span className="ver">{a.address}</span>
            {a.standing !== "clean" &&
              !(a.standing === "unchecked" && w.standing === "unchecked") && (
                <span className={a.standing === "listed" ? "bad-t" : undefined}>
                  {watchedText(a)}
                </span>
              )}
          </li>
        ))}
      {all.length > room && (
        <li>
          <Link to="/network">and {all.length - room} more</Link>
        </li>
      )}
    </ul>
  );
}

// verdict is how the watched entries stand, in one sentence.
function verdict(watched: WatchedRow[]): string {
  const of = (s: WatchedRow["standing"]) =>
    watched.filter((w) => w.standing === s).length;
  const [listed, muted, unchecked, clean] = [
    of("listed"),
    of("muted"),
    of("unchecked"),
    of("clean"),
  ];
  if (unchecked === watched.length) return "None is checked yet";
  const parts = [
    listed > 0 && `${listed} ${isAre(listed)} listed on a threat feed`,
    muted > 0 && `${muted} ${isAre(muted)} listed but muted`,
    listed + muted === 0 && "None is listed on a threat feed",
    unchecked > 0 && `${unchecked} ${isAre(unchecked)} not checked yet`,
    listed + muted > 0 && clean > 0 && `${clean} ${isAre(clean)} clean`,
  ];
  return parts.filter((p) => p !== false).join(", ");
}

// LastEnded is the last listing that ended: how long ago and what it was.
function LastEnded({ l }: { l: ListingRow }) {
  const now = useNow();
  if (l.resolvedAt === null) return null;
  return (
    <>
      {" "}
      The last listing ended {span(l.resolvedAt, now)} ago:{" "}
      <b className="ver">{l.subject}</b>,{" "}
      {age(l.firstSeen, Date.parse(l.resolvedAt))} on{" "}
      {count(l.feeds.length, "feed", "feeds")}.
    </>
  );
}

function Network({ network: n }: { network: Overview["network"] }) {
  return (
    <section aria-label="Network">
      <h2 className="h2 h2-line">
        Network{" "}
        <small>
          {count(n.entries, "address or domain", "addresses and domains")}
        </small>
      </h2>
      {n.entries === 0 ? (
        <p className="state">
          No address is watched yet.{" "}
          <Link to="/network" className="underline">
            Add an address
          </Link>
        </p>
      ) : (
        <>
          <div className="cells">
            {n.watched.map((w) => (
              <Cell
                key={w.id}
                to="/network"
                tone={w.standing}
                text={`${w.value}: ${watchedText(w)}`}
              />
            ))}
          </div>
          <p className="state">{verdict(n.watched)}</p>
          <ul className="plainlist addr">
            {n.watched.map((w) => (
              <li key={w.id}>
                <Square tone={w.standing} />
                <Link to="/network" className="ver">
                  {w.value}
                </Link>
                <span
                  className={
                    w.standing === "listed" ? "addr-st bad-t" : "addr-st"
                  }
                >
                  {watchedText(w)}
                </span>
                <Addresses w={w} />
              </li>
            ))}
          </ul>
          <p className="stand-note">
            {n.lastChecked ? (
              <>
                Feeds read <RelTime at={n.lastChecked} />.
              </>
            ) : (
              "No feed read yet."
            )}
            {n.ended.length > 0 && <LastEnded l={n.ended[0]} />}
          </p>
        </>
      )}
    </section>
  );
}

// tones are the kinds of activity with a colour: worse, a warning, better.
const tones: Record<string, "bad" | "warn" | "ok"> = {
  kev: "bad",
  exploit: "bad",
  "listing-new": "bad",
  "listing-feed": "bad",
  "level-up": "warn",
  "source-error": "warn",
  "alert-failed": "warn",
  "hook-failed": "warn",
  "finding-resolved": "ok",
  "fix-available": "ok",
  "hook-sent": "ok",
  "listing-resolved": "ok",
};

const changesMax = 8;
const changesMs = 30 * 24 * 3_600_000;

// changeDay is "Today 14:10", "27 Dec" on any other day.
function changeDay(iso: string, now: number): string {
  const d = new Date(iso);
  if (d.toDateString() === new Date(now).toDateString())
    return `Today ${formatDateTime(iso).slice(-5)}`;
  return `${d.getDate()} ${d.toLocaleString("en-US", { month: "short" })}`;
}

// linkWord links the first place parts name word, as a word of its own: the
// product radar is not the one in github.com/trick77/radar.
function linkWord(
  parts: ReactNode[],
  word: string,
  to: string,
  className?: string,
): { parts: ReactNode[]; found: boolean } {
  const plain = word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(?<![\\w./-])${plain}(?![\\w/-]|\\.\\w)`, "i");
  for (const [i, part] of parts.entries()) {
    const m = typeof part === "string" ? re.exec(part) : null;
    if (typeof part !== "string" || !m) continue;
    return {
      found: true,
      parts: [
        ...parts.slice(0, i),
        part.slice(0, m.index),
        <Link key={to} to={to} className={className}>
          {m[0]}
        </Link>,
        part.slice(m.index + m[0].length),
        ...parts.slice(i + 1),
      ],
    };
  }
  return { parts, found: false };
}

// ChangeText is the hub's sentence with the product, the vulnerability or the
// address in it linked; a product it does not name goes in front.
function ChangeText({ a, product }: { a: ActivityRow; product?: ProductRow }) {
  if (a.kind.startsWith("listing-")) {
    const text = a.text.replace(
      / listed on (\S+)$/,
      (_, feed: string) => ` listed on ${feedName(feed)}`,
    );
    return linkWord([text], text.split(" ")[0], "/network", "ver").parts;
  }
  let parts: ReactNode[] = [a.text];
  if (a.vulnId)
    parts = linkWord(parts, a.vulnId, vulnUrl(a.vulnId), "ver").parts;
  if (!product) return parts;
  const named = linkWord(parts, product.name, productUrl(product.id));
  if (named.found) return named.parts;
  return (
    <>
      <ProductLink p={product} />: {parts}
    </>
  );
}

const changesTitle = (
  <h2 className="h2 h2-line">
    What changed <small>last 30 days</small>
  </h2>
);

function Changes({ data }: { data: Overview }) {
  const now = useNow();
  const rows = data.activity
    .filter((a) => Date.parse(a.at) >= now - changesMs)
    .slice(0, changesMax);
  return (
    <section aria-label="What changed">
      {changesTitle}
      {rows.length === 0 ? (
        <Empty>Nothing changed in the last 30 days.</Empty>
      ) : (
        <ol className="plainlist changes">
          {rows.map((a, i) => (
            <li key={`${a.at}-${i}`}>
              <time dateTime={a.at} title={formatDateTime(a.at)}>
                {changeDay(a.at, now)}
              </time>
              <Dot tone={tones[a.kind]} />
              <span>
                <ChangeText
                  a={a}
                  product={data.products.find((p) => p.id === a.productId)}
                />
              </span>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

const nth = (n: number) => Array.from({ length: n }, (_, i) => i);

function CellBones({ n }: { n: number }) {
  return (
    <div className="cells">
      {nth(n).map((i) => (
        <i key={i} className="sq" />
      ))}
    </div>
  );
}

// Loading has the measures the page had at the last visit.
function Loading() {
  const [{ m, exact }] = useState(readMeasures);
  const tall = (height: number) => (exact ? { height } : undefined);
  return (
    <div aria-hidden="true">
      <p className="title" style={tall(m.title)}>
        <Bone w={230} />
      </p>
      {m.lead !== null && (
        <p className="lead lead-line" style={tall(m.lead)}>
          <Bone w={120} />
        </p>
      )}
      {m.none !== null && (
        <p className="actions-none" style={tall(m.none)}>
          <Bone w={300} />
        </p>
      )}
      {m.actions.length > 0 && (
        <ul className="plainlist actions">
          {m.actions.map((h, i) => (
            <ActionRow
              key={i}
              style={tall(h)}
              mark={<Bone w={40} />}
              what={[{ main: <Bone w={210} />, sub: <Bone w={170} /> }]}
              why={
                <>
                  <Bone w={260} />
                  <span className="l2">
                    <Bone w={120} />
                  </span>
                </>
              }
            />
          ))}
        </ul>
      )}
      <KeyFigures style={tall(m.figures)} />
      <div className="brief">
        <div>
          <div className="h2 h2-line">
            Software <Bone w={70} />
          </div>
          {m.products === 0 && (
            <p className="state">
              <Bone w={170} />
            </p>
          )}
          <CellBones n={m.products} />
          <ul className="plainlist stand">
            {m.stand.map((h, i) => (
              <li key={i} style={tall(h)}>
                <i className="sq" />
                <b />
                <span>
                  <Bone w={130} />
                </span>
                <span className="stand-names">
                  <Bone w={160} />
                </span>
              </li>
            ))}
          </ul>
          {m.unread !== null && (
            <p className="stand-note" style={tall(m.unread)}>
              <Bone w={220} />
            </p>
          )}
        </div>
        <div>
          <div className="h2 h2-line">
            Network <Bone w={130} />
          </div>
          {m.addr.length > 0 && <CellBones n={m.addr.length} />}
          <p className="state" style={tall(m.state)}>
            <Bone w={200} />
          </p>
          {m.addr.length > 0 && (
            <ul className="plainlist addr">
              {m.addr.map((h, i) => (
                <li key={i} style={tall(h)}>
                  <i className="sq" />
                  <span>
                    <Bone w={130} />
                  </span>
                  {m.addrIps[i] > 0 && (
                    <ul className="plainlist addr-ips">
                      {nth(m.addrIps[i]).map((j) => (
                        <li key={j}>
                          <Bone w={110} />
                        </li>
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ul>
          )}
          {m.feeds !== null && (
            <p className="stand-note" style={tall(m.feeds)}>
              <Bone w={240} />
            </p>
          )}
        </div>
      </div>
      {changesTitle}
      {m.changes.length === 0 ? (
        <Empty>
          <Bone w={220} />
        </Empty>
      ) : (
        <ol className="plainlist changes">
          {m.changes.map((h, i) => (
            <li key={i} style={tall(h)}>
              <span>
                <Bone w={60} />
              </span>
              <Dot />
              <span>
                <Bone w={320} />
              </span>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

// useMeasured keeps the measures of the page for the next visit: after every
// answer, and when a font or another width wraps its text anew.
function useMeasured(data: Overview) {
  const page = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (page.current) saveMeasures(page.current);
  }, [data]);
  useEffect(() => {
    const el = page.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const seen = new ResizeObserver(() => saveMeasures(el));
    seen.observe(el);
    return () => seen.disconnect();
  }, []);
  return page;
}

// HowUrgent says how much of what needs action needs it now.
function HowUrgent({ now, of }: { now: number; of: number }) {
  if (of === 1) return now ? "It cannot wait" : "It can wait a little";
  if (now === 0) return "None of them now";
  return (
    <>
      <b>{now === of ? "All" : now}</b> of them now
    </>
  );
}

function Loaded({ data }: { data: Overview }) {
  const { products, network } = data;
  const items = needsAction(data);
  const now = items.filter((i) => i.urgent).length;
  // Nothing found is an all-clear only once everything was looked at.
  const unread = products.some(halfChecked) || network.unchecked > 0;
  const page = useMeasured(data);
  return (
    <div ref={page}>
      <h1 className="title">
        {items.length > 0
          ? `${count(items.length, "action", "actions")} needed`
          : unread
            ? "Nothing found so far"
            : "No action needed"}
      </h1>
      {(items.length > 0 || unread) && (
        <p className="lead lead-line">
          {items.length === 0 ? (
            "Not everything is checked yet"
          ) : (
            <HowUrgent now={now} of={items.length} />
          )}
        </p>
      )}
      <section aria-label="Needs action">
        {items.length === 0 ? (
          <p className="actions-none">
            {unread
              ? "Nothing so far. What the open checks find shows up here."
              : "Nothing to install and no address to look after."}
          </p>
        ) : (
          <ul className="plainlist actions">
            {items.map((i) => (
              <Todo key={itemKey(i)} item={i} />
            ))}
          </ul>
        )}
      </section>
      <KeyFigures data={data} oldest={oldestOf(items)} />
      <div className="brief">
        <Software products={products} />
        <Network network={network} />
      </div>
      <Changes data={data} />
    </div>
  );
}

export function OverviewPage({ state }: { state: ApiState<Overview> }) {
  // The start page is plain "Radar" in the tab.
  usePageTitle();
  const { data, error, reload } = state;
  return (
    <div className="overview">
      {!data && <h1 className="sr-only">Overview</h1>}
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? <Loaded data={data} /> : !error && <Loading />}
    </div>
  );
}

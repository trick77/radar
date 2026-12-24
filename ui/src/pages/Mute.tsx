// The page behind a mute link: one finding or listing and one button. Opening
// the link changes nothing; only the button does, so link previews cannot mute.
import { useState } from "react";

import { getMute, postMute } from "../api/client";
import type { FindingRow, MuteState } from "../api/types";
import { ErrorNote } from "../components/ErrorNote";
import { findingAction, LevelBadge } from "../components/LevelBadge";
import { feedName } from "../components/ListingRow";
import { isNotFound } from "../components/NotFound";
import { formatDateTime } from "../components/RelTime";
import { SignalChips } from "../components/SignalChips";
import { useApi } from "../data";
import { addressUrl, Link, sep, usePageTitle } from "../router";
import { clip } from "./Overview";

export const maxNote = 500;
// summaryMax keeps an advisory's paragraph-long summary to a few lines.
const summaryMax = 180;

function FindingAbout({ finding: f }: { finding: FindingRow }) {
  const inside = f.component !== f.productId || f.version !== f.running;
  return (
    <>
      <div className="min-w-0">
        <span className="pname">{f.productName}</span>{" "}
        <span className="code">{f.running}</span>
        {inside && (
          <span className="text-muted">
            {sep}
            {f.component} <span className="code">{f.version}</span>
          </span>
        )}
      </div>
      <div className="mute-title">
        <span className="code">{f.vulnId}</span>
        <span className="block" title={f.summary}>
          {clip(f.summary || f.vulnId, summaryMax)}
        </span>
      </div>
      <div className="pills">
        <LevelBadge level={findingAction(f)} />
        <SignalChips finding={{ ...f, muted: false }} />
      </div>
    </>
  );
}

function ListingAbout({ state }: { state: MuteState }) {
  const names = state.names ?? [];
  const feeds = state.feeds ?? [];
  return (
    <>
      <div className="mute-title">
        <span className="ver subject">{state.subject}</span>
      </div>
      {names.length > 0 && <p className="text-muted">{names.join(", ")}</p>}
      <ul className="plainlist mt-3">
        {feeds.map((f) => (
          <li key={f.feed} className={f.goneAt ? "text-faint" : undefined}>
            {feedName(f.feed)}
            {f.goneAt && ", delisted"}
          </li>
        ))}
      </ul>
    </>
  );
}

function Card({
  state,
  onDone,
  token,
}: {
  state: MuteState;
  onDone: (s: MuteState) => void;
  token: string;
}) {
  const listing = state.kind === "listing";
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string>("");

  const submit = () => {
    setBusy(true);
    setFailed("");
    postMute(token, state.muted ? "unmute" : "mute", state.muted ? "" : note)
      .then(
        (next) => {
          setNote("");
          onDone(next);
        },
        (err: unknown) =>
          setFailed(err instanceof Error ? err.message : String(err)),
      )
      .finally(() => setBusy(false));
  };

  return (
    <div className="panel slate">
      {listing ? (
        <ListingAbout state={state} />
      ) : (
        <FindingAbout finding={state.finding} />
      )}

      {state.muted ? (
        <div className="mute-state" role="status">
          <b>
            Muted since{" "}
            {state.mutedAt ? formatDateTime(state.mutedAt) : "an unknown date"}
          </b>
          {state.note ? (
            <span className="block mute-note">{state.note}</span>
          ) : (
            <span className="block text-muted">No note.</span>
          )}
        </div>
      ) : (
        <label className="block mt-4">
          <span className="text-muted text-sm">Note (optional)</span>
          <textarea
            className="note-box"
            maxLength={maxNote}
            value={note}
            placeholder={
              listing
                ? "Why, e.g. delisting is requested"
                : "Why, e.g. the affected module is not deployed"
            }
            onChange={(e) => setNote(e.target.value)}
          />
          <span className="block text-right text-faint text-xs">
            {note.length} / {maxNote}
          </span>
        </label>
      )}

      {failed && (
        <p role="alert" className="text-danger mt-3">
          Could not save: {failed}
        </p>
      )}

      <button
        type="button"
        className={`btn mt-3${state.muted ? "" : " btn-pri"}`}
        disabled={busy}
        onClick={submit}
      >
        {state.muted
          ? "Unmute"
          : listing
            ? "Mute this listing"
            : "Mute this finding"}
      </button>
      <p className="l2 mt-3">
        {listing
          ? "A muted listing stays visible on the dashboard and alerts again if a further feed lists it."
          : "A muted finding stays visible on the dashboard and alerts again if it becomes more urgent or exploited."}
      </p>
      <p className="l2 mt-1">
        {listing ? (
          state.subject && (
            <Link to={addressUrl(state.subject)}>
              Details of {state.subject}
            </Link>
          )
        ) : (
          <Link to={`/v/${encodeURIComponent(state.finding.vulnId)}`}>
            Details of {state.finding.vulnId}
          </Link>
        )}
      </p>
    </div>
  );
}

export function MutePage({ token }: { token: string }) {
  usePageTitle("Mute");
  const { data, error, reload } = useApi(async () => getMute(token), [token]);
  // posted is the answer to the button; it stands until the next load.
  const [posted, setPosted] = useState<
    { state: MuteState; over: MuteState | undefined } | undefined
  >(undefined);
  if (!data && isNotFound(error)) {
    return (
      <div className="mute">
        <p className="mute-invalid">This link is not valid.</p>
      </div>
    );
  }
  const state = posted && posted.over === data ? posted.state : data;
  return (
    <div className="mute">
      <h1 className="title">
        {state?.kind === "listing" ? "Mute a listing" : "Mute a finding"}
      </h1>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {state ? (
        <Card
          key={state.muted ? "muted" : "open"}
          state={state}
          token={token}
          onDone={(next) => {
            setPosted({ state: next, over: data });
            reload();
          }}
        />
      ) : (
        !error && <span className="skeleton skeleton-block" />
      )}
    </div>
  );
}

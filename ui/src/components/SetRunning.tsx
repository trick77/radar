// The control behind a running version set by hand: one button that asks first,
// in place, and then tells the hub.
import { useRef, useState } from "react";
import { flushSync } from "react-dom";

import { setRunning } from "../api/client";
import type { ProductRow, RunningRow } from "../api/types";

// SetChoice is one change: from "" adds to, to "" removes from, both replace.
// label names the choice where there are several.
export type SetChoice = {
  label?: string;
  question: string;
  from: string;
  to: string;
};

type Props = {
  productId: string;
  label: string;
  choices: SetChoice[];
  // onDone runs after the hub took the change.
  onDone?: () => void;
};

type Entry = Pick<RunningRow, "version" | "reported">;

// A change takes only the entry set by hand: a version a host reports too
// keeps running, and the questions say so.
export const replaceChoice = (
  { version, reported }: Entry,
  to: string,
): SetChoice => ({
  label: `Replace ${version}`,
  question: reported
    ? `Also running ${to}? A host still reports ${version}.`
    : `Now running ${to} instead of ${version}?`,
  from: version,
  to,
});

export const removeChoice = ({ version, reported }: Entry): SetChoice => ({
  question: reported
    ? `Remove the entry set by hand? A host still reports ${version}.`
    : `Stop tracking ${version}?`,
  from: version,
  to: "",
});

// SetRunning starts over when what it offers changes: a question reworded by
// a reload must not take the click meant for the old one.
export function SetRunning(props: Props) {
  const key = JSON.stringify([props.productId, props.label, props.choices]);
  return <Control key={key} {...props} />;
}

function Control({ productId, label, choices, onDone }: Props) {
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const button = useRef<HTMLButtonElement>(null);
  const group = useRef<HTMLSpanElement>(null);

  // The clicked button is gone after each step, so the focus moves along. It
  // goes to the question, not to "Yes": a held Enter must not confirm.
  const ask = () => {
    flushSync(() => setAsking(true));
    group.current?.focus();
  };
  const cancel = () => {
    flushSync(() => {
      setAsking(false);
      setError("");
    });
    button.current?.focus();
  };
  const send = (c: SetChoice) => {
    setBusy(true);
    setError("");
    setRunning(productId, c.from, c.to).then(
      () => {
        setBusy(false);
        setAsking(false);
        onDone?.();
      },
      (err: unknown) => {
        setBusy(false);
        setError(err instanceof Error ? err.message : String(err));
      },
    );
  };

  if (!asking)
    return (
      <span className="setrun">
        <button ref={button} type="button" className="textbtn" onClick={ask}>
          {label}
        </button>
      </span>
    );
  const single = choices.length === 1;
  const text = single ? choices[0].question : `${label}:`;
  return (
    <span
      ref={group}
      className="setrun setrun-ask"
      role="group"
      aria-label={text}
      tabIndex={-1}
    >
      {/* The text comes first, so a double click on the button hits no answer. */}
      <span className="setrun-q">{text}</span>
      <span className="setrun-answers">
        {choices.map((c) => (
          <button
            key={`${c.from}|${c.to}`}
            type="button"
            className="textbtn setrun-yes"
            title={single ? undefined : c.question}
            disabled={busy}
            onClick={() => send(c)}
          >
            {single ? "Yes" : (c.label ?? c.question)}
          </button>
        ))}
        <button
          type="button"
          className="textbtn"
          disabled={busy}
          onClick={cancel}
        >
          Cancel
        </button>
      </span>
      {error && (
        <span className="setrun-err" role="alert">
          {error}
        </span>
      )}
    </span>
  );
}

// ReplaceRunning offers to replace a running version by another one; nothing
// for a version that was not set by hand: its agent reports the new one.
export function ReplaceRunning({
  product,
  running,
  to,
  label,
  onDone,
}: {
  product: Pick<ProductRow, "id" | "origin">;
  running: Pick<RunningRow, "version" | "manual" | "reported">;
  to: string;
  label: string;
  onDone?: () => void;
}) {
  if (product.origin !== "file" || !running.manual) return null;
  return (
    <SetRunning
      productId={product.id}
      label={label}
      choices={[replaceChoice(running, to)]}
      onDone={onDone}
    />
  );
}

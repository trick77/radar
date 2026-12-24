// The form that adds an address, a domain or a subnet to watch.
import { useState, type FormEvent } from "react";

import { addEntry } from "../api/client";

export function AddEntry({ onAdded }: { onAdded: () => void }) {
  const [value, setValue] = useState("");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const v = value.trim();
    if (!v || busy) return;
    setBusy(true);
    setFailed("");
    addEntry(v, label.trim())
      .then(
        () => {
          setValue("");
          setLabel("");
          onAdded();
        },
        (err: unknown) =>
          setFailed(err instanceof Error ? err.message : String(err)),
      )
      .finally(() => setBusy(false));
  };

  return (
    <form className="addform" onSubmit={submit}>
      <input
        className="search"
        aria-label="Address, domain or subnet"
        placeholder="Address, domain or subnet"
        autoCapitalize="none"
        autoComplete="off"
        spellCheck={false}
        value={value}
        disabled={busy}
        onChange={(e) => setValue(e.target.value)}
      />
      <input
        className="search short"
        aria-label="Label"
        placeholder="Label, optional"
        autoComplete="off"
        value={label}
        disabled={busy}
        onChange={(e) => setLabel(e.target.value)}
      />
      <button type="submit" className="btn btn-pri" disabled={busy}>
        Watch
      </button>
      {failed && (
        <span role="alert" className="l2 bad-t">
          {failed}
        </span>
      )}
    </form>
  );
}

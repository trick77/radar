// One watched or listed address or segment.
import { usePageTitle } from "../router";

export function AddressPage({ subject }: { subject: string }) {
  usePageTitle(subject);
  return (
    <h1 className="title">
      <span className="ver">{subject}</span>
    </h1>
  );
}

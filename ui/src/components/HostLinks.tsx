// The hosts reported running a version, named as links to their pages.
import { Fragment } from "react";

import type { ProductHost } from "../api/types";
import { hostUrl, Link } from "../router";

// hostLinksMax is how many hosts a running row names before "+N more".
export const hostLinksMax = 5;

// HostLinks names the hosts reported running a version; silent and dropped
// ones step back.
export function HostLinks({ hosts }: { hosts: ProductHost[] }) {
  const shown = hosts.slice(0, hostLinksMax);
  const more = hosts.length - shown.length;
  return (
    <>
      {shown.map((h, i) => (
        <Fragment key={h.name}>
          {i > 0 && ", "}
          <Link
            className={
              h.state === "stale" || h.state === "dropped"
                ? "lnk text-faint"
                : "lnk"
            }
            to={hostUrl(h.name)}
          >
            {h.name}
          </Link>
        </Fragment>
      ))}
      {more > 0 && ` +${more} more`}
    </>
  );
}

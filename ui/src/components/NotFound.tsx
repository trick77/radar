// What a product or vuln page shows for an id Radar does not know; the page
// sets the title.
import { Link } from "../router";

export function NotFound({ what }: { what: string }) {
  return (
    <>
      <h1 className="title">Not found</h1>
      <p className="text-muted">
        Radar knows no {what} by this name.{" "}
        <Link className="lnk" to="/">
          Back to the overview
        </Link>
      </p>
    </>
  );
}

// isNotFound says whether err is the API's 404 (an ApiError, told by its
// status so a mocked client module does not matter).
export function isNotFound(err: Error | undefined): boolean {
  return !!err && "status" in err && err.status === 404;
}

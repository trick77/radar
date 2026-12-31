-- What the newest release of an own image contains, to tell a finding whose fix is only to be deployed from one whose
-- fix has to be made. Times are INTEGER unix seconds.

-- One row per own-image product, stored only once the release was read completely; the last one read stays until the
-- next one is.
CREATE TABLE image_release (
    product_id TEXT PRIMARY KEY REFERENCES product(id) ON DELETE CASCADE,
    digest     TEXT NOT NULL,     -- the digest the tag latest pointed at
    version    TEXT NOT NULL,     -- its version label
    packages   TEXT NOT NULL,     -- JSON array of the packages bundled in it
    read_at    INTEGER NOT NULL
) STRICT;

-- The release above when its contents no longer have the finding's vuln; '' when there is none.
ALTER TABLE finding ADD COLUMN deploy TEXT NOT NULL DEFAULT '';

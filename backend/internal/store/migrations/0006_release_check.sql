-- Known vulnerabilities of the versions Radar points users to: a finding's fix and a window of releases around the
-- running versions, checked against every stored advisory on each judge pass.

-- clean_in = lowest checked version at or above fixed_in with no known vulnerability; '' = none found or not searched.
ALTER TABLE finding ADD COLUMN clean_in TEXT NOT NULL DEFAULT '';
-- fix_known = affected advisories hitting fixed_in; NULL = not checked.
ALTER TABLE finding ADD COLUMN fix_known INTEGER;

-- One checked release of a product's component. A version without a row was not checked.
CREATE TABLE release_check (
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    component  TEXT NOT NULL,
    version    TEXT NOT NULL,
    affected   TEXT NOT NULL DEFAULT '[]',  -- JSON array of vuln ids that affect the version, sorted
    unknown    TEXT NOT NULL DEFAULT '[]',  -- JSON array of vuln ids whose affectedness is unknown, sorted
    complete   INTEGER NOT NULL DEFAULT 1,  -- 0 when the advisory sources are known not to cover the version
    checked_at INTEGER NOT NULL,
    PRIMARY KEY (product_id, component, version)
) STRICT;

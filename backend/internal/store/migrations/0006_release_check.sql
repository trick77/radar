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

-- A product's last WPVulnerability core fetch of one version (running or checked around the running ones).
CREATE TABLE core_fetch (
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    version    TEXT NOT NULL,
    fetched_at INTEGER,                     -- last successful fetch; NULL = never succeeded
    tried_at   INTEGER NOT NULL,            -- last attempt
    fails      INTEGER NOT NULL DEFAULT 0,  -- failed attempts since the last success
    ids        TEXT NOT NULL DEFAULT '[]',  -- JSON array of the advisory ids the last successful fetch returned, sorted
    PRIMARY KEY (product_id, version)
) STRICT;

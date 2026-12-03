-- Initial schema. Times are INTEGER unix seconds. product, component and the 'file' rows of running_version
-- mirror conf/watchlist.yaml, synced on every start.

-- A tracked product, in watchlist order.
CREATE TABLE product (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    repo        TEXT NOT NULL DEFAULT '',
    icon        TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    position    INTEGER NOT NULL,          -- order in the watchlist
    first_seen  INTEGER NOT NULL,
    baseline_at INTEGER                    -- first full ingest finished; NULL = pending
) STRICT;

-- A part of a product looked up on its own: the product itself, a library it manages, a plugin.
CREATE TABLE component (
    id         INTEGER PRIMARY KEY,
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    role       TEXT NOT NULL CHECK (role IN ('self','managed','plugin')),
    UNIQUE (product_id, name)
) STRICT;

-- The package names a component is known by in an advisory ecosystem.
CREATE TABLE component_package (
    component_id INTEGER NOT NULL REFERENCES component(id) ON DELETE CASCADE,
    ecosystem    TEXT NOT NULL,            -- PyPI, Maven, Packagist, JDK, PHP, WordPress, WordPress-plugin
    name         TEXT NOT NULL,
    PRIMARY KEY (component_id, ecosystem, name)
) STRICT;

-- A version of a product in use.
CREATE TABLE running_version (
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    version    TEXT NOT NULL,
    source     TEXT NOT NULL DEFAULT 'file',   -- 'file' now; an inventory feed later
    hosts      INTEGER NOT NULL DEFAULT 1,
    since      INTEGER NOT NULL,
    PRIMARY KEY (product_id, version, source)
) STRICT;

-- How each upstream source last went.
CREATE TABLE source_state (
    source   TEXT PRIMARY KEY,
    last_ok  INTEGER,
    last_err INTEGER,
    err_text TEXT NOT NULL DEFAULT '',
    cursor   TEXT NOT NULL DEFAULT ''
) STRICT;

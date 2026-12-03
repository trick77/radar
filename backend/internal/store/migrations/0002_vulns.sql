-- Vulnerabilities merged across sources by alias, their per-source records and signals; releases and support
-- cycles; findings against the running versions, their alerts, mutes, the activity feed and daily snapshots.
-- Times are INTEGER unix seconds, NULL = unknown.

-- A vulnerability as all its source records together describe it.
CREATE TABLE vuln (
    id          TEXT PRIMARY KEY,            -- canonical id: a CVE id when one is known, else GHSA, else the first source id
    summary     TEXT NOT NULL DEFAULT '',
    details     TEXT NOT NULL DEFAULT '',
    published   INTEGER,
    modified    INTEGER,
    severity    INTEGER NOT NULL DEFAULT 0,  -- source.Severity, highest over the records
    cvss_score  REAL NOT NULL DEFAULT 0,
    cvss_vector TEXT NOT NULL DEFAULT '',
    cwes        TEXT NOT NULL DEFAULT '[]',  -- JSON array
    first_seen  INTEGER NOT NULL
) STRICT;

-- Every id a vuln is known by.
CREATE TABLE vuln_alias (
    alias   TEXT PRIMARY KEY,                -- every id the vuln is known by, its own id included
    vuln_id TEXT NOT NULL REFERENCES vuln(id) ON UPDATE CASCADE ON DELETE CASCADE
) STRICT;
CREATE INDEX vuln_alias_vuln ON vuln_alias(vuln_id);

-- One source's record of a vuln.
CREATE TABLE source_record (
    source      TEXT NOT NULL,
    source_id   TEXT NOT NULL,
    vuln_id     TEXT NOT NULL REFERENCES vuln(id) ON UPDATE CASCADE ON DELETE CASCADE,
    url         TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    details     TEXT NOT NULL DEFAULT '',
    severity    INTEGER NOT NULL DEFAULT 0,
    cvss_score  REAL NOT NULL DEFAULT 0,
    cvss_vector TEXT NOT NULL DEFAULT '',
    cwes        TEXT NOT NULL DEFAULT '[]',
    aliases     TEXT NOT NULL DEFAULT '[]',
    published   INTEGER,
    modified    INTEGER,
    withdrawn   INTEGER NOT NULL DEFAULT 0,
    affected    TEXT NOT NULL DEFAULT '[]',  -- JSON of []source.Affected
    raw         TEXT NOT NULL DEFAULT '',    -- the source's answer, verbatim
    fetched_at  INTEGER NOT NULL,
    PRIMARY KEY (source, source_id)
) STRICT;
CREATE INDEX source_record_vuln ON source_record(vuln_id);

-- Exploitation signals of a vuln: CISA KEV, EPSS, a public exploit, Red Hat's rating.
CREATE TABLE signal (
    vuln_id         TEXT PRIMARY KEY REFERENCES vuln(id) ON UPDATE CASCADE ON DELETE CASCADE,
    kev_added       INTEGER,
    kev_due         INTEGER,
    kev_ransomware  INTEGER NOT NULL DEFAULT 0,
    epss            REAL,
    epss_percentile REAL,
    epss_date       INTEGER,
    exploit_ref     TEXT NOT NULL DEFAULT '',  -- where a public exploit was seen (nuclei template path); '' = none known
    redhat_severity INTEGER NOT NULL DEFAULT 0,
    redhat_score    REAL NOT NULL DEFAULT 0,
    redhat_checked  INTEGER,
    updated_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE component_version (               -- which version of a component a running product version carries
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    component  TEXT NOT NULL,
    running    TEXT NOT NULL,
    version    TEXT NOT NULL,
    PRIMARY KEY (product_id, component, running)
) STRICT;

-- A published version of a product's component.
CREATE TABLE release (
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    component  TEXT NOT NULL,
    version    TEXT NOT NULL,
    published  INTEGER,
    prerelease INTEGER NOT NULL DEFAULT 0,
    yanked     INTEGER NOT NULL DEFAULT 0,
    first_seen INTEGER NOT NULL,
    PRIMARY KEY (product_id, component, version)
) STRICT;

-- A release line's support window.
CREATE TABLE cycle (
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    line       TEXT NOT NULL,
    released   INTEGER,
    eol        INTEGER,
    eol_known  INTEGER NOT NULL DEFAULT 0,
    latest     TEXT NOT NULL DEFAULT '',
    lts        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (product_id, line)
) STRICT;

-- A vuln judged against a component of a running product version.
CREATE TABLE finding (
    id          INTEGER PRIMARY KEY,
    vuln_id     TEXT NOT NULL REFERENCES vuln(id) ON UPDATE CASCADE ON DELETE CASCADE,
    product_id  TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    component   TEXT NOT NULL,               -- component name, not its row id: component rows are replaced when the watchlist changes
    running     TEXT NOT NULL,               -- the product version in use
    version     TEXT NOT NULL,               -- the component version that was judged
    verdict     TEXT NOT NULL CHECK (verdict IN ('affected','unknown')),
    fixed_in    TEXT NOT NULL DEFAULT '',
    level       TEXT NOT NULL CHECK (level IN ('now','soon','watch')),
    triggers    TEXT NOT NULL DEFAULT '[]',  -- JSON array, why the level is what it is
    baseline    INTEGER NOT NULL DEFAULT 0,  -- found during the product's first ingest
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    resolved_at INTEGER,
    UNIQUE (vuln_id, product_id, component, running)
) STRICT;
CREATE INDEX finding_open ON finding(product_id) WHERE resolved_at IS NULL;

-- A push notification, queued until sent.
CREATE TABLE alert (
    id         INTEGER PRIMARY KEY,
    finding_id INTEGER REFERENCES finding(id) ON DELETE CASCADE,  -- NULL for product-level alerts (baseline summary, digest)
    product_id TEXT NOT NULL DEFAULT '',
    dedup      TEXT NOT NULL UNIQUE,         -- "f<finding id>:<trigger>", "baseline:<product>", "digest:<iso week>"
    level      TEXT NOT NULL,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    sent_at    INTEGER,
    attempts   INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
) STRICT;

-- A finding the user silenced.
CREATE TABLE mute (
    finding_id INTEGER PRIMARY KEY REFERENCES finding(id) ON DELETE CASCADE,
    muted_at   INTEGER NOT NULL,
    level      TEXT NOT NULL,                -- the finding's level when it was muted; a higher level later alerts again
    note       TEXT NOT NULL DEFAULT ''
) STRICT;

-- The activity feed.
CREATE TABLE activity (
    id         INTEGER PRIMARY KEY,
    at         INTEGER NOT NULL,
    kind       TEXT NOT NULL,                -- finding-new, finding-resolved, level-up, kev, exploit, release, alert-sent, alert-failed, muted, unmuted, source-error
    product_id TEXT NOT NULL DEFAULT '',
    vuln_id    TEXT NOT NULL DEFAULT '',
    text       TEXT NOT NULL
) STRICT;
CREATE INDEX activity_at ON activity(at);

-- Open findings per product and level, once a day.
CREATE TABLE snapshot (
    day        TEXT NOT NULL,                -- 2006-01-02, UTC
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    now        INTEGER NOT NULL,
    soon       INTEGER NOT NULL,
    watch      INTEGER NOT NULL,
    PRIMARY KEY (day, product_id)
) STRICT;

-- A language model's text about a vuln, kept until its input changes.
CREATE TABLE llm_output (
    vuln_id    TEXT NOT NULL REFERENCES vuln(id) ON UPDATE CASCADE ON DELETE CASCADE,
    kind       TEXT NOT NULL,                -- 'plain', 'needs'
    model      TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    output     TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (vuln_id, kind)
) STRICT;

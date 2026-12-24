-- The operator's own public addresses, watched against threat feeds. A subject is what a listing or a mute is about: an
-- IP address or a CIDR prefix as text, normalised by the caller. Times are INTEGER unix seconds.

-- An address, domain or subnet the operator entered in the UI.
CREATE TABLE net_entry (
    id           INTEGER PRIMARY KEY AUTOINCREMENT, -- never reused: a pass may still hold a deleted entry
    kind         TEXT NOT NULL CHECK (kind IN ('address','domain','subnet')),
    value        TEXT NOT NULL UNIQUE,         -- normalised
    label        TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    last_checked INTEGER,                      -- last time it was matched against at least one threat feed; NULL = never
    error        TEXT NOT NULL DEFAULT ''      -- why the last lookup failed; '' = it went well
) STRICT;

-- What an entry stands or stood for: one row per stretch of time, so an address that returns gets a second row.
CREATE TABLE net_entry_address (
    id         INTEGER PRIMARY KEY,
    entry_id   INTEGER NOT NULL REFERENCES net_entry(id) ON DELETE CASCADE,
    address    TEXT NOT NULL,                  -- an IP, or the CIDR of a subnet entry
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,               -- last DNS answer that had it; missing for a day, it ends
    until      INTEGER,                        -- when the entry stopped leading to it; NULL = current
    drop_id    TEXT NOT NULL DEFAULT ''        -- Spamhaus SBL id of a DROP entry covering or overlapping it; display only
) STRICT;
CREATE UNIQUE INDEX net_entry_address_current ON net_entry_address (entry_id, address) WHERE until IS NULL;
CREATE INDEX net_entry_address_entry ON net_entry_address (entry_id);

-- One episode of a subject being listed: listed again after it resolved, it gets a new row, so it alerts again.
CREATE TABLE net_listing (
    id          INTEGER PRIMARY KEY,
    subject     TEXT NOT NULL,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    resolved_at INTEGER                        -- NULL = open
) STRICT;
CREATE UNIQUE INDEX net_listing_open ON net_listing (subject) WHERE resolved_at IS NULL;
CREATE INDEX net_listing_subject ON net_listing (subject);

-- The evidence of a listing: a feed that lists or listed the subject during the episode.
CREATE TABLE net_listing_feed (
    listing_id INTEGER NOT NULL REFERENCES net_listing(id) ON DELETE CASCADE,
    feed       TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',       -- what the feed says beyond listing it: a counter, the prefix that matched
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    gone_at    INTEGER,                        -- when the feed stopped listing it; NULL = it still does
    PRIMARY KEY (listing_id, feed)
) STRICT;

-- An announced network around a watched subject; display only, never a finding.
CREATE TABLE net_network (
    prefix  TEXT PRIMARY KEY,
    asn     INTEGER NOT NULL,
    as_name TEXT NOT NULL DEFAULT '',
    listed  INTEGER NOT NULL DEFAULT 0,        -- feed entries inside the prefix
    own     INTEGER NOT NULL DEFAULT 0,        -- of those, the operator's own
    drop_id TEXT NOT NULL DEFAULT ''           -- Spamhaus SBL id when DROP has the whole prefix
) STRICT;

-- A subject the user silenced. Tied to the subject, not to a listing: it outlives delisting and relisting.
CREATE TABLE net_mute (
    subject  TEXT PRIMARY KEY,
    muted_at INTEGER NOT NULL,
    feeds    TEXT NOT NULL DEFAULT '[]',       -- JSON array: the feeds listing it when it was muted; another one ends the mute
    note     TEXT NOT NULL DEFAULT ''
) STRICT;

-- The listing an alert is about; NULL for the alerts of findings and products and for a subnet's summary.
ALTER TABLE alert ADD COLUMN listing_id INTEGER REFERENCES net_listing(id) ON DELETE CASCADE;
CREATE INDEX alert_listing ON alert (listing_id) WHERE listing_id IS NOT NULL;

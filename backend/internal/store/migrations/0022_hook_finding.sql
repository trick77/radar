-- The own-image findings pushed to the hook, one row per finding and so per running version. The hook goes by this
-- state, not by the alerts: an alert is held back for a version told of through another one, the hook must not be.
-- Starts empty on purpose: every open finding goes once, also one whose earlier push the receiver could not use.
-- Times are INTEGER unix seconds.
CREATE TABLE hook_finding (
    finding_id INTEGER PRIMARY KEY REFERENCES finding(id) ON DELETE CASCADE,
    level      TEXT NOT NULL,     -- the level it was last pushed at
    queued_at  INTEGER NOT NULL
) STRICT;

-- No delivery goes with an alert any more.
ALTER TABLE hook_delivery DROP COLUMN alert_id;

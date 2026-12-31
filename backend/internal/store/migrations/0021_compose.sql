-- The compose project of each reported container, and the findings of third-party images a compose stack starts, as
-- they go to the hook. Times are INTEGER unix seconds.

-- compose_project = the container's label com.docker.compose.project; '' when it has none or the agent is too old to
-- report it.
ALTER TABLE host_image ADD COLUMN compose_project TEXT NOT NULL DEFAULT '';

-- One finding of a third-party image a compose stack of repo starts, as owed or pushed to the hook. No foreign keys:
-- the rows outlive their findings on purpose, they keep a finding from being pushed twice.
CREATE TABLE hook_compose (
    repo       TEXT NOT NULL,             -- GitHub owner/name of the own image in the same compose project
    image      TEXT NOT NULL,             -- the ref the container runs, without digest
    vuln_id    TEXT NOT NULL,
    fixed_in   TEXT NOT NULL,
    level      TEXT NOT NULL DEFAULT '',  -- the level it was last pushed at; '' while waiting
    tag        TEXT NOT NULL DEFAULT '',  -- the registry tag found to carry the fix; '' while none
    checked_at INTEGER NOT NULL,          -- last registry check
    queued_at  INTEGER,                   -- NULL = waiting for the tag
    PRIMARY KEY (repo, image, vuln_id, fixed_in)
) STRICT;

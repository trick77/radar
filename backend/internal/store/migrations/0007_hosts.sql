-- Enrolled hosts and what each host's agent last observed on it: container images and packages. The 'agent' rows
-- of running_version are derived from these observations. Times are INTEGER unix seconds.

-- An enrolled host; its agent authenticates with a token stored only as its hash.
CREATE TABLE host (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    token_hash    BLOB NOT NULL UNIQUE,        -- SHA-256 of the agent token
    created_at    INTEGER NOT NULL,
    last_seen     INTEGER,                     -- last accepted report; NULL = never
    agent_version TEXT NOT NULL DEFAULT '',
    reported_name TEXT NOT NULL DEFAULT '',    -- hostname the agent reports; display only, never identity
    os_id         TEXT NOT NULL DEFAULT '',
    os_version    TEXT NOT NULL DEFAULT '',
    arch          TEXT NOT NULL DEFAULT '',
    collect_error TEXT NOT NULL DEFAULT ''
) STRICT;

-- A container a host's agent saw, with its image and the product version it maps to.
CREATE TABLE host_image (
    host_id       INTEGER NOT NULL REFERENCES host(id) ON DELETE CASCADE,
    socket        TEXT NOT NULL,
    container     TEXT NOT NULL,               -- container name, not id: a recreated container keeps its row
    runtime       TEXT NOT NULL CHECK (runtime IN ('docker','podman')),
    image         TEXT NOT NULL,
    digest        TEXT NOT NULL DEFAULT '',
    image_id      TEXT NOT NULL DEFAULT '',
    version_label TEXT NOT NULL DEFAULT '',
    product_id    TEXT REFERENCES product(id) ON DELETE SET NULL,  -- NULL = not assigned
    version       TEXT NOT NULL DEFAULT '',                        -- '' = version unknown
    last_seen     INTEGER NOT NULL,                                -- last report that listed it
    PRIMARY KEY (host_id, socket, container)
) STRICT;
CREATE INDEX host_image_product ON host_image (product_id) WHERE product_id IS NOT NULL;

-- A package a host's agent saw installed, with the product it maps to.
CREATE TABLE host_package (
    host_id    INTEGER NOT NULL REFERENCES host(id) ON DELETE CASCADE,
    ecosystem  TEXT NOT NULL,
    name       TEXT NOT NULL,
    version    TEXT NOT NULL,
    product_id TEXT REFERENCES product(id) ON DELETE SET NULL,
    last_seen  INTEGER NOT NULL,
    PRIMARY KEY (host_id, ecosystem, name)
) STRICT;
CREATE INDEX host_package_product ON host_package (product_id) WHERE product_id IS NOT NULL;

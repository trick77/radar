-- Products made from our own container images next to the watchlist's, the packages bundled in such an image, what
-- was read of each image digest, and the outgoing hook deliveries queued with an alert. Times are INTEGER unix
-- seconds.

-- origin = 'file' (conf/watchlist.yaml) or 'image' (a reported image an own_images pattern covers); the watchlist sync
-- deletes only 'file' products it no longer lists. image = the own image's repository, ghcr.io/trick77/radar-agent;
-- '' for 'file'.
ALTER TABLE product ADD COLUMN origin TEXT NOT NULL DEFAULT 'file';
ALTER TABLE product ADD COLUMN image TEXT NOT NULL DEFAULT '';

-- component.role also takes 'bundled' (a package inside an own image). A CHECK change needs a table rebuild, and the
-- file runs in one transaction with foreign_keys on (no pragma switches them off there): dropping component would
-- cascade-delete component_package. So both tables are copied aside, dropped child first, created anew and refilled
-- with their ids; nothing else references component.
CREATE TABLE component_copy AS SELECT id, product_id, name, role FROM component;
CREATE TABLE component_package_copy AS SELECT component_id, ecosystem, name FROM component_package;
DROP TABLE component_package;
DROP TABLE component;

-- A part of a product looked up on its own: the product itself, a library it manages, a plugin, a package bundled
-- in an own image.
CREATE TABLE component (
    id         INTEGER PRIMARY KEY,
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    role       TEXT NOT NULL CHECK (role IN ('self','managed','plugin','bundled')),
    UNIQUE (product_id, name)
) STRICT;

-- The package names a component is known by in an advisory ecosystem.
CREATE TABLE component_package (
    component_id INTEGER NOT NULL REFERENCES component(id) ON DELETE CASCADE,
    ecosystem    TEXT NOT NULL,            -- PyPI, Maven, Packagist, JDK, PHP, WordPress, WordPress-plugin, Go, GitHub, npm, Debian
    name         TEXT NOT NULL,
    PRIMARY KEY (component_id, ecosystem, name)
) STRICT;

INSERT INTO component (id, product_id, name, role) SELECT id, product_id, name, role FROM component_copy;
INSERT INTO component_package (component_id, ecosystem, name)
    SELECT component_id, ecosystem, name FROM component_package_copy;
DROP TABLE component_copy;
DROP TABLE component_package_copy;

-- What was read of one image digest of an own-image product: its SBOM attestation and the package-lock.json at the
-- release commit. *_status '' = not tried yet; *_at = the last attempt; version, repo (GitHub owner/name) and revision
-- (the commit) come from the image config.
CREATE TABLE image_scan (
    product_id  TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    digest      TEXT NOT NULL,             -- repo digest, sha256:...
    version     TEXT NOT NULL DEFAULT '',
    repo        TEXT NOT NULL DEFAULT '',
    revision    TEXT NOT NULL DEFAULT '',
    sbom_status TEXT NOT NULL DEFAULT '' CHECK (sbom_status IN ('','ok','missing','error')),
    sbom_at     INTEGER,
    sbom_error  TEXT NOT NULL DEFAULT '',
    npm_status  TEXT NOT NULL DEFAULT '' CHECK (npm_status IN ('','ok','none','error')),
    npm_at      INTEGER,
    npm_error   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (product_id, digest)
) STRICT;

-- A POST to the configured hook URL, queued in the transaction of the alert it goes with. alert_id is NULL once the
-- alert is gone: the delivery keeps its own payload (JSON).
CREATE TABLE hook_delivery (
    id           INTEGER PRIMARY KEY,
    alert_id     INTEGER REFERENCES alert(id) ON DELETE SET NULL,
    payload      TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    sent_at      INTEGER,                  -- NULL = pending
    attempts     INTEGER NOT NULL DEFAULT 0,
    last_error   TEXT NOT NULL DEFAULT '',
    last_attempt INTEGER,                  -- last failed send; NULL = never tried
    gave_up_at   INTEGER                   -- dropped for good; NULL = may still go
) STRICT;

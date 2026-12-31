-- The programs a bundled package is compiled into (names, joined by ", ") when every one is copied ready-built from
-- upstream, so that only their maker's next build can raise it; '' when the image's own repo can.
ALTER TABLE component_version ADD COLUMN upstream TEXT NOT NULL DEFAULT '';

-- 1 = the SBOM was read before its programs were kept: it is read again, its contents stay valid until then. No reset
-- of sbom_status: a digest the registry no longer has would lose its contents for good.
ALTER TABLE image_scan ADD COLUMN sbom_stale INTEGER NOT NULL DEFAULT 0;
UPDATE image_scan SET sbom_stale = 1 WHERE sbom_status = 'ok';

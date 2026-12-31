-- The programs a bundled package is compiled into (names, joined by ", ") when every one is copied ready-built from
-- upstream, so that only their maker's next build can raise it; '' when the image's own repo can.
ALTER TABLE component_version ADD COLUMN upstream TEXT NOT NULL DEFAULT '';

-- The SBOMs read so far did not keep the programs: read them again.
UPDATE image_scan SET sbom_status = '' WHERE sbom_status = 'ok';

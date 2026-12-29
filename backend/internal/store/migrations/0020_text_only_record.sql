-- 1 = fetched by id only for the CVE's words, because no source record of the vuln has any: no severity, aliases,
-- dates or affected versions. It counts only while the other records say nothing, and is fetched again now and then.
ALTER TABLE source_record ADD COLUMN text_only INTEGER NOT NULL DEFAULT 0 CHECK (text_only IN (0, 1));
CREATE INDEX source_record_text_only ON source_record(vuln_id) WHERE text_only = 1;

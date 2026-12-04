-- Alert retries spaced by time and given up by age; the finding that took over another after a running-version
-- change.

-- last_attempt = when the last send failed (NULL = never tried); gave_up_at = when the alert was dropped for good.
ALTER TABLE alert ADD COLUMN last_attempt INTEGER;
ALTER TABLE alert ADD COLUMN gave_up_at INTEGER;
-- Rows the attempt cap gave up on before these columns existed.
UPDATE alert SET gave_up_at = created_at WHERE sent_at IS NULL AND attempts >= 5;

-- The finding that inherited this one's alerts and mute when the running version changed; mute links of the old id
-- follow it.
ALTER TABLE finding ADD COLUMN successor_id INTEGER REFERENCES finding(id) ON DELETE SET NULL;

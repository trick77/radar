-- The versions no host reports belong to the database: source = 'manual' is set by hand in the UI, seeded from the
-- watchlist's running: when a product is new to Radar. The watchlist's rows become such rows, since kept.
UPDATE running_version SET source = 'manual' WHERE source = 'file';

-- When a fast pass first judged the version, unix seconds; NULL = not judged yet. Rows from before the column stay
-- NULL: whether they were ever fully judged was never recorded, the first fast pass after the start sets it.
ALTER TABLE running_version ADD COLUMN judged_at INTEGER;

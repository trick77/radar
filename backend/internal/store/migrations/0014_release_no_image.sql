-- A product whose watchlist names a registry counts a release as stable only when that image repository has a tag
-- for it (PyPI can be ahead of the published images). Set by the poller from each successful tag listing, for the
-- fetched releases and the stored ones alike; a failed listing keeps the stored flags and marks a release first seen
-- then. Cleared when the product names no registry.
ALTER TABLE release ADD COLUMN no_image INTEGER NOT NULL DEFAULT 0;

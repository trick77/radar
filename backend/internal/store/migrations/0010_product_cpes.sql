-- The NVD CPEs a github product names in the watchlist (jdk and php have fixed ones). The poller only sees stored
-- products, so the CPEs have to live here to reach the NVD pass.

-- cpes = space-separated vendor:product pairs; '' = none given.
ALTER TABLE product ADD COLUMN cpes TEXT NOT NULL DEFAULT '';

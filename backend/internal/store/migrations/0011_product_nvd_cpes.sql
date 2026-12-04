-- The CPE set of a github product whose CVEs NVD returned in full. NVD may be such a product's only advisory source,
-- so a new or changed set is backfilled with every CVE of each CPE instead of the 120-day window; the product then
-- follows the shared NVD cursor. Written by the poller, never by the watchlist sync.

-- nvd_cpes = space-separated vendor:product pairs, sorted; '' = no full fetch yet.
ALTER TABLE product ADD COLUMN nvd_cpes TEXT NOT NULL DEFAULT '';

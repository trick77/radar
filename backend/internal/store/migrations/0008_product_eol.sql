-- A product's endoflife.date slug from the watchlist, for kinds whose slug the watchlist names (go). The poller only
-- sees stored products, so the slug has to live here to reach the support-date lookup.

-- eol = endoflife.date product slug; '' = none given.
ALTER TABLE product ADD COLUMN eol TEXT NOT NULL DEFAULT '';

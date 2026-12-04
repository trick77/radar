-- Alerts stored as already sent without a push of their own, and the baseline of each component.

-- covered = the row only records a trigger as already told (by a summary or another alert); it was never pushed.
-- Rows written before this column existed are recognised by their empty body.
ALTER TABLE alert ADD COLUMN covered INTEGER NOT NULL DEFAULT 0;
UPDATE alert SET covered = 1 WHERE body = '' AND sent_at IS NOT NULL;

-- When a component's first complete scan finished. Keyed by name, not component row id: component rows are
-- replaced when the watchlist changes. A component without a row on a baselined product was added later; its first
-- findings are summarised once instead of pushed one by one.
CREATE TABLE component_baseline (
    product_id  TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    component   TEXT NOT NULL,
    baseline_at INTEGER NOT NULL,
    PRIMARY KEY (product_id, component)
) STRICT;
INSERT INTO component_baseline (product_id, component, baseline_at)
    SELECT c.product_id, c.name, p.baseline_at FROM component c JOIN product p ON p.id = c.product_id
    WHERE p.baseline_at IS NOT NULL;

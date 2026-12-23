-- The plain texts queued for the hook, per vuln id as its findings were pushed: a vuln that is renamed and pushed again
-- under its new id is a second row. No foreign key on it: the pushed id may be an alias by now.
CREATE TABLE hook_text (
    vuln_id     TEXT PRIMARY KEY,
    written_at  INTEGER NOT NULL,          -- llm_output.created_at of the text queued last
    delivery_id INTEGER NOT NULL REFERENCES hook_delivery(id) ON DELETE CASCADE -- the delivery that carries it
) STRICT;

-- How the listed neighbours of an announced network moved and where in it they sit; display only, like net_network.

-- The count of an announced network on a day: the last one of that day from a pass that read every block list. Kept
-- for 90 days, also for a network nothing watches any more. No foreign key: net_network is replaced as a whole.
CREATE TABLE net_network_day (
    day    TEXT NOT NULL,                      -- 2006-01-02, UTC
    prefix TEXT NOT NULL,
    listed INTEGER NOT NULL,
    own    INTEGER NOT NULL,
    PRIMARY KEY (day, prefix)
) STRICT;

-- JSON array: the feed entries in each of the equal parts the prefix is cut into, first part first; [] = not counted.
ALTER TABLE net_network ADD COLUMN cells TEXT NOT NULL DEFAULT '[]';

-- 1 = listed, own and cells come from a pass that could not read every block list: too low to compare with a day.
ALTER TABLE net_network ADD COLUMN partial INTEGER NOT NULL DEFAULT 0 CHECK (partial IN (0, 1));

-- Feed entries of others in the /24 (IPv6: /48) around the address; NULL = not counted, or a subnet wider than that.
ALTER TABLE net_entry_address ADD COLUMN near INTEGER;

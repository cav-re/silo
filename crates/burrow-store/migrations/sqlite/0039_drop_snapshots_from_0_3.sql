-- Every snapshot 0.3 took was resealed before 0.5 applied this, which it
-- checks before migrating.
DROP TABLE snapshots_from_0_3;

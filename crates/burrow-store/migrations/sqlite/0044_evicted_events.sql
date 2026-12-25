-- An `evicted` event says why the node evicted the sandbox's local state and
-- how much of its disk that freed, as typed columns like a session's cause.
ALTER TABLE events ADD COLUMN evicted_by INTEGER NOT NULL DEFAULT 0;
ALTER TABLE events ADD COLUMN freed_bytes BIGINT NOT NULL DEFAULT 0;

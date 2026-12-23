-- Every lifecycle event is named after its transition, and the cause of a VM
-- starting or ending is a typed column rather than the detail text. A move
-- logged `started` "adopted:<node>" on the node that took the sandbox up and
-- `stopped` "released" on the one that let it go; both are now `moved` (15),
-- the first with the source node as its detail. A fork logged `created`
-- "fork:<id>" and is now `forked` (16) with the source in source_sandbox_id.
-- A session that ended in failure logged `stopped` "failed" and is now
-- `failed` (17). A usage interval records the label of the event that closed
-- it, so those labels follow the events.
ALTER TABLE events ADD COLUMN started_by INTEGER NOT NULL DEFAULT 0;
ALTER TABLE events ADD COLUMN ended_by INTEGER NOT NULL DEFAULT 0;
ALTER TABLE events ADD COLUMN source_sandbox_id TEXT NOT NULL DEFAULT '';

UPDATE events SET kind = 15, detail = substr(detail, 9)
WHERE kind = 2 AND detail LIKE 'adopted:%';
UPDATE events SET kind = 15 WHERE kind = 4 AND detail = 'released';
UPDATE events SET kind = 16, source_sandbox_id = substr(detail, 6), detail = ''
WHERE kind = 1 AND detail LIKE 'fork:%';
UPDATE events SET kind = 17 WHERE kind = 4 AND detail = 'failed';

UPDATE events SET started_by = CASE detail
    WHEN 'boot' THEN 1 WHEN 'restore' THEN 2 WHEN 'resume' THEN 3 ELSE 0 END
WHERE kind IN (2, 14);
UPDATE events SET detail = '' WHERE kind IN (2, 14) AND started_by != 0;
UPDATE events SET ended_by = CASE detail
    WHEN 'suspended' THEN 1 WHEN 'deleted' THEN 2 WHEN 'failed' THEN 3 WHEN 'unknown' THEN 4
    WHEN 'stopped' THEN 5 WHEN 'guest_exited' THEN 6 WHEN 'crashed' THEN 7 ELSE 0 END
WHERE kind IN (4, 13, 17);
UPDATE events SET detail = '' WHERE kind IN (4, 13, 17) AND ended_by != 0;

UPDATE usage_intervals SET closed_by = 'moved'
WHERE closed_by IN ('started', 'stopped') AND EXISTS (
    SELECT 1 FROM events
    WHERE events.sandbox_id = usage_intervals.sandbox_id
      AND events.at = usage_intervals.ended_at AND events.kind = 15
);
UPDATE usage_intervals SET closed_by = 'forked'
WHERE closed_by = 'created' AND EXISTS (
    SELECT 1 FROM events
    WHERE events.sandbox_id = usage_intervals.sandbox_id
      AND events.at = usage_intervals.ended_at AND events.kind = 16
);
UPDATE usage_intervals SET closed_by = 'failed'
WHERE closed_by = 'stopped' AND EXISTS (
    SELECT 1 FROM events
    WHERE events.sandbox_id = usage_intervals.sandbox_id
      AND events.at = usage_intervals.ended_at AND events.kind = 17
);

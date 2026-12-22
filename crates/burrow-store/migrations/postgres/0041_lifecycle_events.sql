-- Lifecycle events are named after the transition. A suspend used to log
-- `stopped` with detail "suspended" and a resume `started` with detail
-- "resume"; they are now `suspended` (13) and `resumed` (14). `destroyed`
-- (5) keeps its number as `deleted`. A usage interval records the label of
-- the event that closed it, so those labels follow the events.
UPDATE events SET kind = 13 WHERE kind = 4 AND detail = 'suspended';
UPDATE events SET kind = 14 WHERE kind = 2 AND detail = 'resume';
UPDATE usage_intervals SET closed_by = 'deleted' WHERE closed_by = 'destroyed';
UPDATE usage_intervals SET closed_by = 'suspended'
WHERE closed_by = 'stopped' AND EXISTS (
    SELECT 1 FROM events
    WHERE events.sandbox_id = usage_intervals.sandbox_id
      AND events.at = usage_intervals.ended_at AND events.kind = 13
);
UPDATE usage_intervals SET closed_by = 'resumed'
WHERE closed_by = 'started' AND EXISTS (
    SELECT 1 FROM events
    WHERE events.sandbox_id = usage_intervals.sandbox_id
      AND events.at = usage_intervals.ended_at AND events.kind = 14
);

-- Node ids that were written off. The join token cannot register one again:
-- only the node itself, presenting the credential it still holds, returns
-- under it.
CREATE TABLE node_tombstones (
    node_id           TEXT PRIMARY KEY,
    last_heartbeat_ms INTEGER NOT NULL
);
-- The node a sandbox kept with no node was last placed on. Only that node
-- takes it back by reporting it.
ALTER TABLE placements ADD COLUMN last_node_id TEXT NOT NULL DEFAULT '';

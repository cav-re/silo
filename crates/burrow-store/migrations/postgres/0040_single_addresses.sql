-- A sandbox's lease is the index of one address in the pool, not of a /30,
-- and a node's slice is counted in addresses. Each recorded slice keeps its
-- range. 0.5 refuses a node that holds sandboxes leased under 0.4, so no row
-- here names a /30.
ALTER TABLE sandboxes RENAME COLUMN lease_block TO lease_index;
ALTER TABLE address_pool RENAME COLUMN blocks_per_node TO addresses_per_node;
UPDATE address_pool SET addresses_per_node = addresses_per_node * 4;

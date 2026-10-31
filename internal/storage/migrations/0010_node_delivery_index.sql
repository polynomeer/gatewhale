-- GateWhale migration 0010: find a node's deployment rows by node (S7-04b).
-- The node view reads each node's latest row per policy; the existing keys
-- all start with the deployment.

CREATE INDEX deployment_nodes_node ON deployment_nodes (node_id, policy_id);

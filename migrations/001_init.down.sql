-- Rollback ActGuard PostgreSQL 16 Schema (001_init.down.sql)

DROP TRIGGER IF EXISTS trg_otel_spans_ring_buffer ON otel_spans;
DROP FUNCTION IF EXISTS enforce_otel_spans_ring_buffer();

DROP TABLE IF EXISTS chaos_runs;
DROP TABLE IF EXISTS otel_spans;
DROP TABLE IF EXISTS outbox_events;
DROP TABLE IF EXISTS mcp_policies;
DROP TABLE IF EXISTS webhook_events;
DROP TABLE IF EXISTS action_transitions;
DROP TABLE IF EXISTS actions;

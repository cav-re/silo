-- Every audit record, whatever it is about, is one row of one shape: the
-- fields all records share, a kind, and that kind's payload as JSON. The
-- egress records become rows of kind `egress`, made by the sandbox itself.
CREATE TABLE audit (
    id              BIGSERIAL PRIMARY KEY,
    at_ms           BIGINT NOT NULL,
    kind            TEXT NOT NULL,
    sandbox_id      TEXT NOT NULL,
    actor           TEXT NOT NULL,
    token_id        TEXT NOT NULL,
    is_allowed      BIGINT NOT NULL,
    reason          TEXT NOT NULL,
    dropped_records BIGINT NOT NULL,
    payload_json    TEXT NOT NULL
);
INSERT INTO audit
    (id, at_ms, kind, sandbox_id, actor, token_id, is_allowed, reason, dropped_records,
     payload_json)
SELECT id, at_ms, 'egress', sandbox_id, 'sandbox', '', allowed, reason, 0,
       json_build_object('source_ip', source_ip, 'destination', destination, 'host', host,
                         'port', port, 'bytes_sent', bytes_sent,
                         'bytes_received', bytes_received)::text
FROM audit_egress;
SELECT setval(pg_get_serial_sequence('audit', 'id'), COALESCE(MAX(id), 0) + 1, false) FROM audit;
DROP TABLE audit_egress;
CREATE INDEX audit_by_sandbox ON audit(sandbox_id, id DESC);
CREATE INDEX audit_by_time ON audit(at_ms);

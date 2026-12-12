-- 0029_registration_cache
--
-- Persist public RDAP registration responses so opening a zone does not query
-- external registries repeatedly and a container restart does not discard the
-- last successful result.

CREATE TABLE registration_cache (
    domain       TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    retrieved_at TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

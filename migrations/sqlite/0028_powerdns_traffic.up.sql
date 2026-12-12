-- 0028_powerdns_traffic
--
-- PowerDNS exposes UDP/TCP query counters as cumulative process counters.
-- Store periodic snapshots so the dashboard can derive actual traffic per
-- interval instead of showing a monotonically increasing lifetime total.

CREATE TABLE powerdns_stat_samples (
    id          TEXT PRIMARY KEY,
    occurred_at TEXT NOT NULL,
    node_id     TEXT NOT NULL,
    node_name   TEXT NOT NULL,
    udp_queries INTEGER NOT NULL,
    tcp_queries INTEGER NOT NULL
);

CREATE INDEX idx_powerdns_stat_samples_node_time
    ON powerdns_stat_samples(node_id, occurred_at);
CREATE INDEX idx_powerdns_stat_samples_time
    ON powerdns_stat_samples(occurred_at);

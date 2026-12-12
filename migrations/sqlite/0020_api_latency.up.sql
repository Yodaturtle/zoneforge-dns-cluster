-- 0020_api_latency
--
-- The old latency_ms column measured the runtime of the complete node selftest.
-- That value is not an API latency and may include several requests. Keep it
-- for historical compatibility, but start a clean measurement series in a new
-- nullable column. Existing rows remain NULL and therefore cannot be mixed
-- into the new API-latency graph accidentally.

ALTER TABLE health_samples ADD COLUMN api_latency_ms INTEGER;

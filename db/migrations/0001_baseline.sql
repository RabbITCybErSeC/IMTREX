-- 0001_baseline: records the pre-migration baseline in schema_migrations.
-- The baseline schema itself is still applied from db/schema.sql; this marker
-- makes schema_migrations authoritative from the first version onward.
SELECT 1;

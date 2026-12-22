-- Dedicated new Google database only. Bind parameters from the same private provisioning channel as server env.
-- Run once via parameterized client inside transaction after access.sql.
INSERT INTO sa_policy(singleton,owner_id,owner_email,owner_sub,mode)
SELECT true,$1::uuid,lower(trim($2::text)),$3::text,'restricted'
WHERE NOT EXISTS (SELECT 1 FROM users) AND NOT EXISTS (SELECT 1 FROM sa_policy)
RETURNING singleton;
-- Require exactly one result. Never update owner from a sign-in request.

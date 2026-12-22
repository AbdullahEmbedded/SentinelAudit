-- Apply only to the isolated Neon demo after the integrated schema. No real accounts imported.
BEGIN;
CREATE TABLE sa_policy (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 owner_id uuid NOT NULL, owner_sub text NOT NULL CHECK(owner_sub ~ '^[A-Za-z0-9_-]{1,255}$'), owner_email text NOT NULL CHECK(owner_email=lower(owner_email)),
 mode text NOT NULL DEFAULT 'restricted' CHECK(mode IN ('restricted','public')),
 expires timestamptz, version integer NOT NULL DEFAULT 1,
 changed timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE sa_members (
 google_sub text PRIMARY KEY CHECK(google_sub ~ '^[A-Za-z0-9_-]{1,255}$'), email text UNIQUE CHECK(email=lower(email)), allowed boolean NOT NULL DEFAULT false,
 suspended boolean NOT NULL DEFAULT false, verified timestamptz, uid varchar(64) UNIQUE REFERENCES users(id),
 CHECK((uid IS NULL)=(verified IS NULL) AND (uid IS NULL)=(email IS NULL))
);
CREATE TABLE sa_challenges (binding char(64) PRIMARY KEY, nonce char(64) UNIQUE NOT NULL, expires timestamptz NOT NULL); CREATE TABLE sa_usage (bucket text PRIMARY KEY, hits int NOT NULL, expires timestamptz NOT NULL);
CREATE TABLE sa_history (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, happened timestamptz DEFAULT clock_timestamp(),
 actor uuid NOT NULL, action text NOT NULL, subject text NOT NULL, version int NOT NULL
);
CREATE TABLE sa_files (key text PRIMARY KEY, bytes bytea NOT NULL CHECK(octet_length(bytes)<=131072),
 created timestamptz DEFAULT clock_timestamp());
CREATE FUNCTION sa_file_cleanup() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN DELETE FROM sa_files WHERE key=OLD.stored_key; RETURN OLD; END $$;
CREATE TRIGGER sa_file_cleanup AFTER DELETE ON reports FOR EACH ROW EXECUTE FUNCTION sa_file_cleanup();
CREATE FUNCTION sa_example() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.user_id IS NULL OR NEW.input_mode <> 'url_only' OR NEW.target_url IS DISTINCT FROM 'https://campus.example.invalid'
 OR NEW.authorization_confirmed IS NOT TRUE OR NEW.project_name NOT IN ('DEMO - No real scan - Library','DEMO - No real scan - Admissions','DEMO - No real scan - Student portal')
 OR NEW.scope_description <> 'Synthetic exercise only. No real scan.' THEN RAISE EXCEPTION 'Invalid demonstration'; END IF;
 PERFORM pg_advisory_xact_lock(hashtext(NEW.user_id));
 IF (SELECT count(*) FROM audits WHERE user_id=NEW.user_id)>10 THEN RAISE EXCEPTION 'Demo quota'; END IF;
 UPDATE audits SET status='reviewing' WHERE id=NEW.id;
 INSERT INTO audit_scans(id,audit_id,scan_status,total_findings,medium_count,low_count,scanners_run,scanners_skipped,isolation_type,created_at,started_at,completed_at)
 VALUES('demo-'||NEW.id,NEW.id,'completed',2,1,1,'["synthetic-demo-no-scan"]','["live-scanning-disabled"]','synthetic-example-only',NEW.created_at,NEW.created_at,NEW.created_at);
 INSERT INTO vulnerability_findings(id,audit_id,scan_id,scanner_id,rule_id,category,severity,title,description,recommendation,confidence,fingerprint,created_at)
 SELECT gen_random_uuid()::text,NEW.id,'demo-'||NEW.id,'synthetic-demo-no-scan',code,'dast',sev,
 'Synthetic example - '||label,'Teaching example only. No system was tested.',fix,'low',gen_random_uuid()::text,NEW.created_at
 FROM (VALUES ('DEMO-01','medium','Missing content policy','Define trusted script sources and verify the policy before enforcing it.'),
 ('DEMO-02','low','Cached account page','Return Cache-Control: no-store on private responses and verify sign-out.')) AS sample(code,sev,label,fix);
 RETURN NEW;
END $$;
CREATE TRIGGER sa_example AFTER INSERT ON audits FOR EACH ROW EXECUTE FUNCTION sa_example();
COMMIT;

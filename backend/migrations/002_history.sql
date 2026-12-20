ALTER TABLE projects ADD COLUMN archived_at timestamptz;
ALTER TABLE vulnerability_occurrences ADD COLUMN advisory jsonb;
-- Freeze the best available metadata for legacy occurrences.
UPDATE vulnerability_occurrences o SET advisory=to_jsonb(v)-'raw_enrichment'
FROM vulnerabilities v WHERE v.id=o.vulnerability_id;
CREATE FUNCTION capture_advisory() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 SELECT to_jsonb(v)-'raw_enrichment' INTO NEW.advisory FROM vulnerabilities v WHERE id=NEW.vulnerability_id;
 RETURN NEW;
END $$;
CREATE TRIGGER capture_advisory BEFORE INSERT ON vulnerability_occurrences
FOR EACH ROW EXECUTE FUNCTION capture_advisory();

CREATE FUNCTION guard_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='scans' THEN
   IF OLD.status IN ('completed','completed_with_warnings') THEN
     RAISE EXCEPTION 'Completed scans are immutable';
   END IF;
 ELSIF EXISTS(SELECT 1 FROM scans WHERE id=OLD.scan_id AND status IN ('completed','completed_with_warnings')) THEN
   RAISE EXCEPTION 'Historical evidence is immutable';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['scans','scan_sources','scan_events','ecosystems','components','dependency_relationships','vulnerability_occurrences','license_occurrences','sboms','reports'] LOOP
 EXECUTE format('CREATE TRIGGER protect_history BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION guard_snapshot()',t);
 END LOOP;
END $$;
CREATE INDEX history_by_completion ON scans(project_id,completed_at,id) WHERE status IN ('completed','completed_with_warnings');
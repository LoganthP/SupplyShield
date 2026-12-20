-- Final report files and execution events are appended during publication.
-- Other evidence has to be present before a scan enters a completed state.
CREATE FUNCTION prevent_late_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM scans WHERE id=NEW.scan_id AND status IN ('completed','completed_with_warnings')) THEN
   RAISE EXCEPTION 'Cannot append to a completed inventory';
 END IF;
 RETURN NEW;
END $$;
DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['scan_sources','ecosystems','components','dependency_relationships','vulnerability_occurrences','license_occurrences','sboms'] LOOP
 EXECUTE format('CREATE TRIGGER seal_history BEFORE INSERT ON %I FOR EACH ROW EXECUTE FUNCTION prevent_late_evidence()',t);
 END LOOP;
END $$;
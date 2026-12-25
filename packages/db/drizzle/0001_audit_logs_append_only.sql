-- Specification 5.2, table 9, from Phase 1: a BEFORE UPDATE OR DELETE trigger
-- on audit_logs raises an error. TRUNCATE is intentionally not covered:
-- PostgreSQL does not fire DELETE triggers for TRUNCATE, and the integration
-- harnesses empty the table that way. Production application roles must hold
-- only INSERT and SELECT on audit_logs (checklist L1).
CREATE FUNCTION audit_logs_reject_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
	RAISE EXCEPTION 'audit_logs is append-only: % is not allowed', TG_OP
		USING ERRCODE = 'P0001';
END;
$$;--> statement-breakpoint
CREATE TRIGGER audit_logs_append_only
	BEFORE UPDATE OR DELETE ON audit_logs
	FOR EACH ROW
	EXECUTE FUNCTION audit_logs_reject_mutation();

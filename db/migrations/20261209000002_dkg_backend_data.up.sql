ALTER TABLE dkg_session ADD COLUMN backend_data bytea;

COMMENT ON COLUMN dkg_session.backend_data IS 'Backend-owned public data for partial verification and combination, mirrored from the signed DKG transcript when Core persists its share. Never holds a secret share.';

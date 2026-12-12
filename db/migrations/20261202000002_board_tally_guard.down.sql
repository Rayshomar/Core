ALTER TABLE board_entry DROP COLUMN tally_guard;
COMMENT ON COLUMN board_entry.submitter_signature IS 'Authority or verifier signature over keccak256(payload) for DKG messages, partials and attestations';

ALTER TABLE board_entry ADD COLUMN tally_guard bytea
    CHECK (tally_guard IS NULL OR (kind = 'cipher_tally' AND octet_length(tally_guard) = 36));

COMMENT ON COLUMN board_entry.tally_guard IS 'For a newly validated cipher tally only: 4-byte big-endian checked count followed by its 32-byte cipher-tally hash. Derived when appending the signed entry [TD-05] [DF-05].';
COMMENT ON COLUMN board_entry.submitter_signature IS 'Voter signature over the no-chain ballot signature hash on kind-2 entries [DF-20]; authority or verifier signature over keccak256(payload) for DKG messages, partials and attestations [DF-13].';

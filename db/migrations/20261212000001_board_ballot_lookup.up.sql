-- The consecutive ballot index is the second ABI field, after the tuple offset and leaf.
CREATE INDEX board_entry_ballot_index_idx
    ON board_entry (attempt_id, substring(payload FROM 65 FOR 32)) WHERE kind = 'ballot';

COMMENT ON INDEX board_entry_ballot_index_idx IS
    'Locates the signed ballot entry by attempt and ABI index word for verification [DF-05]';

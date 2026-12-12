-- The published leaf list of a no-chain attempt, stored when the participants are frozen at Starting
-- (db/Design.md §4.4, eligibility §3).

ALTER TABLE election_attempt ADD COLUMN leaf_list bytea;

COMMENT ON COLUMN election_attempt.leaf_list IS 'Bytes of the published leaf list, abi.encode(LeafEntry[]) in leaf_index order (Proposed, #37); set at Starting, the bytes leaf_list_ref references. Kept after the identity mapping is erased';

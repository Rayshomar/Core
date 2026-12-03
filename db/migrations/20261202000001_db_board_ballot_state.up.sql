-- Rebuildable no-chain ballot guards; the signed board log remains authoritative (P2).
CREATE TABLE db_board_ballot_state (
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    ballot_index bigint NOT NULL CHECK (ballot_index >= 0),
    leaf bytea NOT NULL CHECK (octet_length(leaf) = 32),
    status smallint NOT NULL CHECK (status IN (0, 1, 2)),
    PRIMARY KEY (attempt_id, ballot_index)
);

CREATE INDEX db_board_ballot_state_leaf_idx ON db_board_ballot_state (attempt_id, leaf) INCLUDE (status);
CREATE INDEX db_board_ballot_state_status_idx ON db_board_ballot_state (attempt_id, status, ballot_index);

-- The board append-only trigger rejects TRUNCATE itself. A foreign key into
-- board_entry would make PostgreSQL reject it before the trigger runs.
CREATE TABLE db_board_ballot_checkpoint (
    attempt_id uuid PRIMARY KEY REFERENCES election_attempt (id),
    log_seq bigint NOT NULL CHECK (log_seq >= 0)
);

CREATE INDEX board_entry_ballot_state_idx ON board_entry (attempt_id, seq)
    WHERE kind IN ('ballot', 'ballot_verification');

CREATE INDEX board_entry_guard_state_idx ON board_entry (attempt_id, seq)
    WHERE kind IN ('configuration', 'transition', 'dkg_message', 'cipher_tally',
                   'tally_attestation', 'partial_decryption', 'result');

COMMENT ON TABLE db_board_ballot_state IS 'No-chain guards projected from the signed board log [BS-15] [BS-16] [SM-36]; separate from the application ballot mirror.';
COMMENT ON COLUMN db_board_ballot_state.attempt_id IS 'No-chain attempt.';
COMMENT ON COLUMN db_board_ballot_state.ballot_index IS 'The consecutive ballot index carried by the signed ballot entry.';
COMMENT ON COLUMN db_board_ballot_state.leaf IS 'Voter leaf carried by the signed ballot entry.';
COMMENT ON COLUMN db_board_ballot_state.status IS 'Board status code: 0 pending, 1 verified, 2 rejected (single policy).';
COMMENT ON TABLE db_board_ballot_checkpoint IS 'Latest signed ballot or verification entry represented in db_board_ballot_state.';
COMMENT ON COLUMN db_board_ballot_checkpoint.attempt_id IS 'No-chain attempt.';
COMMENT ON COLUMN db_board_ballot_checkpoint.log_seq IS 'The signed log position represented in the guard state.';

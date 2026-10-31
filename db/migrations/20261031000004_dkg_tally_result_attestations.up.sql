-- DKG, tally, partial decryptions, result and attestations: dkg_session, dkg_message, tally,
-- partial_decryption, result, tally_attestation (db/Design.md §3, §4.9, §4.11, §4.19).

CREATE TYPE dkg_status AS ENUM ('open', 'completed', 'aborted');
CREATE TYPE partial_status AS ENUM ('posted', 'valid', 'invalid');
CREATE TYPE attestation_subject AS ENUM ('tally', 'result');

-- 4.9 dkg_session and dkg_message
CREATE TABLE dkg_session (
    id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL UNIQUE REFERENCES election_attempt (id),
    session_id bytea NOT NULL,
    backend text NOT NULL,
    round integer NOT NULL,
    round_deadline timestamptz,
    status dkg_status NOT NULL,
    transcript_hash bytea,
    blame jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT dkg_session_session_id_len CHECK (octet_length(session_id) = 32),
    CONSTRAINT dkg_session_transcript_hash_len CHECK (octet_length(transcript_hash) = 32)
);

CREATE TABLE dkg_message (
    id uuid PRIMARY KEY,
    session_id uuid NOT NULL REFERENCES dkg_session (id),
    round integer NOT NULL,
    from_party smallint NOT NULL,
    to_party smallint,
    payload_hash bytea NOT NULL,
    payload_ref jsonb NOT NULL,
    tx_hash bytea,
    block_number bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- A broadcast (to_party NULL) counts as one value, so a sender posts one per round.
    CONSTRAINT dkg_message_session_round_parties_key
        UNIQUE NULLS NOT DISTINCT (session_id, round, from_party, to_party),
    CONSTRAINT dkg_message_payload_hash_len CHECK (octet_length(payload_hash) = 32),
    CONSTRAINT dkg_message_tx_hash_len CHECK (octet_length(tx_hash) = 32)
);

-- 4.11 tally, partial_decryption and result
CREATE TABLE tally (
    attempt_id uuid PRIMARY KEY REFERENCES election_attempt (id),
    counted_list_hash bytea NOT NULL,
    counted_count integer NOT NULL,
    cipher_tally_hash bytea NOT NULL,
    cipher_tally_ref jsonb NOT NULL,
    computed_at timestamptz NOT NULL,
    posted_tx_id uuid REFERENCES chain_tx (id),
    CONSTRAINT tally_counted_list_hash_len CHECK (octet_length(counted_list_hash) = 32),
    CONSTRAINT tally_cipher_tally_hash_len CHECK (octet_length(cipher_tally_hash) = 32)
);

CREATE TABLE partial_decryption (
    id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    party_index smallint NOT NULL,
    share_hash bytea NOT NULL,
    share_ref jsonb NOT NULL,
    status partial_status NOT NULL,
    tx_hash bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT partial_decryption_attempt_party_key UNIQUE (attempt_id, party_index),
    CONSTRAINT partial_decryption_share_hash_len CHECK (octet_length(share_hash) = 32),
    CONSTRAINT partial_decryption_tx_hash_len CHECK (octet_length(tx_hash) = 32)
);

CREATE TABLE result (
    attempt_id uuid PRIMARY KEY REFERENCES election_attempt (id),
    result jsonb NOT NULL,
    result_hash bytea NOT NULL,
    posted_tx_id uuid REFERENCES chain_tx (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT result_result_hash_len CHECK (octet_length(result_hash) = 32)
);

-- 4.19 tally_attestation
CREATE TABLE tally_attestation (
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    verifier bytea NOT NULL,
    subject attestation_subject NOT NULL,
    attested_hash bytea NOT NULL,
    tx_hash bytea NOT NULL,
    block_number bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (attempt_id, verifier, subject),
    CONSTRAINT tally_attestation_verifier_len CHECK (octet_length(verifier) = 20),
    CONSTRAINT tally_attestation_attested_hash_len CHECK (octet_length(attested_hash) = 32),
    CONSTRAINT tally_attestation_tx_hash_len CHECK (octet_length(tx_hash) = 32)
);

-- Comments
COMMENT ON TABLE dkg_session IS 'DKG sessions. Mirror, plus coordinator state. One session per attempt; an aborted session ends the attempt (BA-15).';
COMMENT ON COLUMN dkg_session.id IS 'Primary key';
COMMENT ON COLUMN dkg_session.attempt_id IS 'Attempt; unique: one session per attempt';
COMMENT ON COLUMN dkg_session.session_id IS 'On-chain session ID (32 bytes)';
COMMENT ON COLUMN dkg_session.backend IS 'DKG backend ID';
COMMENT ON COLUMN dkg_session.round IS 'Current round';
COMMENT ON COLUMN dkg_session.round_deadline IS 'Deadline of the current round';
COMMENT ON COLUMN dkg_session.status IS 'DKG status';
COMMENT ON COLUMN dkg_session.transcript_hash IS 'Final transcript hash (32 bytes)';
COMMENT ON COLUMN dkg_session.blame IS 'Misbehaving parties, if aborted';
COMMENT ON COLUMN dkg_session.created_at IS 'Creation time';
COMMENT ON COLUMN dkg_session.updated_at IS 'Last update time';

COMMENT ON TABLE dkg_message IS 'DKG transcript: the messages of a session. Mirror. Starting only. Unique per (session, round, sender, recipient); a broadcast (null recipient) counts as one value.';
COMMENT ON COLUMN dkg_message.id IS 'Primary key';
COMMENT ON COLUMN dkg_message.session_id IS 'Session';
COMMENT ON COLUMN dkg_message.round IS 'Round';
COMMENT ON COLUMN dkg_message.from_party IS 'Sender index';
COMMENT ON COLUMN dkg_message.to_party IS 'Recipient index; null = broadcast';
COMMENT ON COLUMN dkg_message.payload_hash IS 'Hash of the message payload (32 bytes)';
COMMENT ON COLUMN dkg_message.payload_ref IS 'BlobRef: where the payload lives';
COMMENT ON COLUMN dkg_message.tx_hash IS 'Inclusion: transaction hash (32 bytes)';
COMMENT ON COLUMN dkg_message.block_number IS 'Inclusion: block number';
COMMENT ON COLUMN dkg_message.created_at IS 'Creation time';

COMMENT ON TABLE tally IS 'Cipher tally of an attempt. Mirror. Finishing; kept forever.';
COMMENT ON COLUMN tally.attempt_id IS 'Primary key; attempt';
COMMENT ON COLUMN tally.counted_list_hash IS 'Hash of the counted-ballot index list (32 bytes)';
COMMENT ON COLUMN tally.counted_count IS 'Number of counted ballots';
COMMENT ON COLUMN tally.cipher_tally_hash IS 'Hash of the cipher tally (32 bytes)';
COMMENT ON COLUMN tally.cipher_tally_ref IS 'BlobRef: where the cipher tally lives';
COMMENT ON COLUMN tally.computed_at IS 'Computation time';
COMMENT ON COLUMN tally.posted_tx_id IS 'Transaction that posted the tally';

COMMENT ON TABLE partial_decryption IS 'Partial decryptions of the cipher tally, one per key holder. Mirror. Finishing; kept forever.';
COMMENT ON COLUMN partial_decryption.id IS 'Primary key';
COMMENT ON COLUMN partial_decryption.attempt_id IS 'Attempt; unique with party_index';
COMMENT ON COLUMN partial_decryption.party_index IS 'Key holder; the BBSC accepts one partial per party (BA-13)';
COMMENT ON COLUMN partial_decryption.share_hash IS 'Hash of share and proof (32 bytes)';
COMMENT ON COLUMN partial_decryption.share_ref IS 'BlobRef: where the share lives';
COMMENT ON COLUMN partial_decryption.status IS 'Posted, then valid or invalid after Core''s check (informational; verifiers attest the result, BA-23)';
COMMENT ON COLUMN partial_decryption.tx_hash IS 'Inclusion: transaction hash (32 bytes)';
COMMENT ON COLUMN partial_decryption.created_at IS 'Creation time';
COMMENT ON COLUMN partial_decryption.updated_at IS 'Last update time';

COMMENT ON TABLE result IS 'Decoded result of an attempt. Mirror. Finishing; kept forever.';
COMMENT ON COLUMN result.attempt_id IS 'Primary key; attempt';
COMMENT ON COLUMN result.result IS 'Decoded result per ballot type';
COMMENT ON COLUMN result.result_hash IS 'Hash posted on the BBSC (32 bytes)';
COMMENT ON COLUMN result.posted_tx_id IS 'Transaction that posted the result';
COMMENT ON COLUMN result.created_at IS 'Creation time';

COMMENT ON TABLE tally_attestation IS 'Verifier attestations of the cipher tally and of the result (BA-22, BA-23). Mirror. Finishing; kept forever.';
COMMENT ON COLUMN tally_attestation.attempt_id IS 'Primary key, part 1';
COMMENT ON COLUMN tally_attestation.verifier IS 'Primary key, part 2: verifier address (20 bytes)';
COMMENT ON COLUMN tally_attestation.subject IS 'Primary key, part 3: tally or result';
COMMENT ON COLUMN tally_attestation.attested_hash IS 'The attested cipher-tally hash or result hash (32 bytes)';
COMMENT ON COLUMN tally_attestation.tx_hash IS 'Attestation transaction (32 bytes)';
COMMENT ON COLUMN tally_attestation.block_number IS 'Block of the attestation';
COMMENT ON COLUMN tally_attestation.created_at IS 'Creation time';

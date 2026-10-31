-- Board, audit and WASM artifacts: board_entry (append-only), state_transition, wasm_artifact
-- (db/Design.md §4.15-§4.17, ADR-0067 point 4, data formats §6).

-- 4.16 board_entry
CREATE TABLE board_entry (
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    seq bigint NOT NULL,
    prev_hash bytea NOT NULL,
    kind text NOT NULL,
    payload bytea NOT NULL,
    created_at timestamptz NOT NULL,
    entry_hash bytea NOT NULL,
    signature bytea NOT NULL,
    submitter_signature bytea,
    PRIMARY KEY (attempt_id, seq),
    CONSTRAINT board_entry_prev_hash_len CHECK (octet_length(prev_hash) = 32),
    CONSTRAINT board_entry_entry_hash_len CHECK (octet_length(entry_hash) = 32)
);

-- ADR-0067 point 4: append-only, by trigger and by grants.
CREATE FUNCTION board_entry_append_only() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    RAISE EXCEPTION 'board_entry is append-only (% not allowed)', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER board_entry_no_update_delete
    BEFORE UPDATE OR DELETE ON board_entry
    FOR EACH ROW EXECUTE FUNCTION board_entry_append_only();
CREATE TRIGGER board_entry_no_truncate
    BEFORE TRUNCATE ON board_entry
    FOR EACH STATEMENT EXECUTE FUNCTION board_entry_append_only();

-- The trigger is the enforcement. PUBLIC holds no table privileges by default, so this revoke is
-- only a safeguard; the runtime role's grants are a deployment step (db/README.md §2).
REVOKE UPDATE, DELETE, TRUNCATE ON board_entry FROM PUBLIC;

-- 4.17 state_transition
CREATE TABLE state_transition (
    id bigserial PRIMARY KEY,
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    from_state attempt_state NOT NULL,
    to_state attempt_state NOT NULL,
    actor text NOT NULL,
    reason text,
    request_id text,
    chain_tx_id uuid REFERENCES chain_tx (id),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- 4.15 wasm_artifact
CREATE TABLE wasm_artifact (
    id uuid PRIMARY KEY,
    module text NOT NULL,
    version text NOT NULL,
    file text NOT NULL,
    sha256 bytea NOT NULL,
    size bigint NOT NULL,
    manifest_version text NOT NULL,
    published_at timestamptz NOT NULL,
    CONSTRAINT wasm_artifact_module_version_file_key UNIQUE (module, version, file),
    CONSTRAINT wasm_artifact_sha256_len CHECK (octet_length(sha256) = 32)
);

-- Comments
COMMENT ON FUNCTION board_entry_append_only() IS 'Trigger function: rejects UPDATE, DELETE and TRUNCATE on board_entry (ADR-0067 point 4).';

COMMENT ON TABLE board_entry IS 'The bulletin board itself when target = none (no-chain mode only). Core-owned. Append-only: a trigger rejects UPDATE, DELETE and TRUNCATE, the runtime role is granted SELECT, INSERT only (a deployment step, db/README.md §2) (ADR-0067 point 4); kept.';
COMMENT ON COLUMN board_entry.attempt_id IS 'Primary key, part 1';
COMMENT ON COLUMN board_entry.seq IS 'Primary key, part 2: position in the attempt''s log';
COMMENT ON COLUMN board_entry.prev_hash IS 'Previous entry hash (32 bytes)';
COMMENT ON COLUMN board_entry.kind IS 'Event kind';
COMMENT ON COLUMN board_entry.payload IS 'ABI-encoded event fields';
COMMENT ON COLUMN board_entry.created_at IS 'Core''s timestamp (part of the hash)';
COMMENT ON COLUMN board_entry.entry_hash IS 'Entry hash (32 bytes)';
COMMENT ON COLUMN board_entry.signature IS 'Core operator signature';
COMMENT ON COLUMN board_entry.submitter_signature IS 'Authority or verifier signature over keccak256(payload) for DKG messages, partials and attestations';

COMMENT ON TABLE state_transition IS 'Audit trail of attempt state transitions. Core-owned. Append-only by convention; kept forever.';
COMMENT ON COLUMN state_transition.id IS 'Primary key';
COMMENT ON COLUMN state_transition.attempt_id IS 'Attempt';
COMMENT ON COLUMN state_transition.from_state IS 'State before';
COMMENT ON COLUMN state_transition.to_state IS 'State after';
COMMENT ON COLUMN state_transition.actor IS 'interface, scheduler or core';
COMMENT ON COLUMN state_transition.reason IS 'e.g. funds_insufficient, dkg_aborted, threshold_not_reached';
COMMENT ON COLUMN state_transition.request_id IS 'Correlates with the Main API request';
COMMENT ON COLUMN state_transition.chain_tx_id IS 'On-chain transition, if any';
COMMENT ON COLUMN state_transition.created_at IS 'Creation time';

COMMENT ON TABLE wasm_artifact IS 'Released WASM artifacts served by Core. Core-owned.';
COMMENT ON COLUMN wasm_artifact.id IS 'Primary key';
COMMENT ON COLUMN wasm_artifact.module IS 'signing, dkg, encryption or decryption';
COMMENT ON COLUMN wasm_artifact.version IS 'Release version';
COMMENT ON COLUMN wasm_artifact.file IS 'Artifact file name';
COMMENT ON COLUMN wasm_artifact.sha256 IS 'Digest pinned on BBSCs and used for SRI (32 bytes)';
COMMENT ON COLUMN wasm_artifact.size IS 'Size in bytes';
COMMENT ON COLUMN wasm_artifact.manifest_version IS 'The signed release manifest that lists this artifact (BA-24)';
COMMENT ON COLUMN wasm_artifact.published_at IS 'Publication time';

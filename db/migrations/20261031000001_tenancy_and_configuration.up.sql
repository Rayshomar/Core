-- Tenancy and configuration: organization, deployer, election, election_attempt (db/Design.md §3, §4.1-§4.4).
-- UUID v7 ids come from the application (no DB default).

CREATE TYPE deployer_scope AS ENUM ('organization', 'election', 'operator');
CREATE TYPE deployment_target AS ENUM ('evm', 'none');
CREATE TYPE revote_policy AS ENUM ('single', 'last_counts');
CREATE TYPE storage_strategy AS ENUM ('calldata', 'storage', 'offchain');
CREATE TYPE attempt_state AS ENUM (
    'ready', 'starting', 'in_progress', 'stopped', 'finishing', 'finished', 'cancelled', 'failed'
);
CREATE TYPE registration_mode AS ENUM ('interface_or_token', 'token_only');

-- 4.1 organization
CREATE TABLE organization (
    id uuid PRIMARY KEY,
    external_id text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- 4.2 deployer
CREATE TABLE deployer (
    id uuid PRIMARY KEY,
    organization_id uuid REFERENCES organization (id),
    scope deployer_scope NOT NULL,
    chain_id bigint NOT NULL,
    address bytea NOT NULL,
    multisig jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT deployer_address_len CHECK (octet_length(address) = 20),
    CONSTRAINT deployer_organization_iff_not_operator
        CHECK ((organization_id IS NULL) = (scope = 'operator')),
    CONSTRAINT deployer_chain_address_key UNIQUE (chain_id, address)
);

-- 4.3 election
CREATE TABLE election (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organization (id),
    external_id text NOT NULL,
    name text NOT NULL,
    ballot_type text NOT NULL,
    ballot_params jsonb NOT NULL,
    start_at timestamptz NOT NULL,
    end_at timestamptz NOT NULL,
    threshold smallint NOT NULL,
    revote_policy revote_policy NOT NULL,
    storage_strategy storage_strategy NOT NULL,
    verifier_set jsonb NOT NULL,
    attestations_required smallint NOT NULL,
    min_counted integer NOT NULL,
    max_ballots_per_leaf smallint NOT NULL,
    dkg_round_secs integer NOT NULL,
    verification_window_secs integer NOT NULL,
    attestation_window_secs integer NOT NULL,
    decryption_window_secs integer NOT NULL,
    result_window_secs integer NOT NULL,
    registration_mode registration_mode NOT NULL DEFAULT 'interface_or_token',
    report_invalid boolean NOT NULL,
    mapping_retention_days integer NOT NULL,
    target deployment_target NOT NULL,
    chain_id bigint,
    deployer_id uuid REFERENCES deployer (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT election_organization_external_key UNIQUE (organization_id, external_id),
    CONSTRAINT election_threshold_min CHECK (threshold >= 2),
    CONSTRAINT election_attestations_required_min CHECK (attestations_required >= 1),
    CONSTRAINT election_min_counted_min CHECK (min_counted >= 1),
    CONSTRAINT election_max_ballots_per_leaf_min CHECK (max_ballots_per_leaf >= 1),
    CONSTRAINT election_dkg_round_secs_pos CHECK (dkg_round_secs > 0),
    CONSTRAINT election_verification_window_secs_pos CHECK (verification_window_secs > 0),
    CONSTRAINT election_attestation_window_secs_pos CHECK (attestation_window_secs > 0),
    CONSTRAINT election_decryption_window_secs_pos CHECK (decryption_window_secs > 0),
    CONSTRAINT election_result_window_secs_pos CHECK (result_window_secs > 0),
    CONSTRAINT election_mapping_retention_days_min CHECK (mapping_retention_days >= 0),
    CONSTRAINT election_evm_needs_chain_and_deployer
        CHECK (target <> 'evm' OR (chain_id IS NOT NULL AND deployer_id IS NOT NULL))
);

-- 4.4 election_attempt
CREATE TABLE election_attempt (
    id uuid PRIMARY KEY,
    election_id uuid NOT NULL REFERENCES election (id),
    attempt_no integer NOT NULL,
    state attempt_state NOT NULL,
    bbsc_address bytea,
    eligibility_root bytea,
    leaf_list_ref jsonb,
    tally_width smallint,
    wasm_pins jsonb,
    protocol_version text,
    tfhe_version text,
    tfhe_params text,
    params_hash bytea,
    zk_compute_load text,
    backend_id text,
    chain_permissioned boolean NOT NULL DEFAULT false,
    archive_ref jsonb,
    failure_reason text,
    excluded_authorities jsonb,
    registration_stats_ref jsonb,
    registrations_reset boolean NOT NULL DEFAULT false,
    state_changed_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT election_attempt_election_no_key UNIQUE (election_id, attempt_no),
    CONSTRAINT election_attempt_bbsc_address_len CHECK (octet_length(bbsc_address) = 20),
    CONSTRAINT election_attempt_eligibility_root_len CHECK (octet_length(eligibility_root) = 32),
    CONSTRAINT election_attempt_params_hash_len CHECK (octet_length(params_hash) = 32)
);

ALTER TABLE election
    ADD COLUMN current_attempt_id uuid REFERENCES election_attempt (id);

-- Comments
COMMENT ON TABLE organization IS 'A tenant: the organization an election belongs to (BA-14). Core-owned.';
COMMENT ON COLUMN organization.id IS 'Primary key';
COMMENT ON COLUMN organization.external_id IS 'Opaque organization ID from the Interface; unique';
COMMENT ON COLUMN organization.created_at IS 'Creation time';
COMMENT ON COLUMN organization.updated_at IS 'Last update time';

COMMENT ON TABLE deployer IS 'A DSC and its scope. Core-owned, address mirrored.';
COMMENT ON COLUMN deployer.id IS 'Primary key';
COMMENT ON COLUMN deployer.organization_id IS 'Owner organization; null for operator scope';
COMMENT ON COLUMN deployer.scope IS 'Organization, election or operator';
COMMENT ON COLUMN deployer.chain_id IS 'Chain where it lives';
COMMENT ON COLUMN deployer.address IS 'DSC address (20 bytes); unique with chain_id';
COMMENT ON COLUMN deployer.multisig IS 'Owners (addresses) and threshold, as configured on chain';
COMMENT ON COLUMN deployer.created_at IS 'Creation time';

COMMENT ON TABLE election IS 'The stable identity and configuration of an election across attempts. Core-owned.';
COMMENT ON COLUMN election.id IS 'Primary key; part of registration messages';
COMMENT ON COLUMN election.organization_id IS 'Tenant';
COMMENT ON COLUMN election.external_id IS 'Opaque ID from the Interface; unique per organization';
COMMENT ON COLUMN election.name IS 'Election title (published on the BBSC)';
COMMENT ON COLUMN election.ballot_type IS 'Ballot type id, e.g. multi_choice/v1';
COMMENT ON COLUMN election.ballot_params IS 'Ballot type parameters (candidates, groups, weighting, ...)';
COMMENT ON COLUMN election.start_at IS 'Start of the voting window';
COMMENT ON COLUMN election.end_at IS 'End of the voting window';
COMMENT ON COLUMN election.threshold IS 't, the decryption threshold; CHECK (threshold >= 2)';
COMMENT ON COLUMN election.revote_policy IS 'Re-voting policy (BA-20)';
COMMENT ON COLUMN election.storage_strategy IS 'Where ballot bytes live (BA-11)';
COMMENT ON COLUMN election.verifier_set IS 'Addresses of the tally verifiers proposed by the Interface and approved by the authorities in DKG round 0; must not include Core''s operator (BA-22, BA-21)';
COMMENT ON COLUMN election.attestations_required IS 'q; CHECK (attestations_required >= 1). Core-API requires at least 2, and allows 1 only with the insecure-dev backend (BA-22, ADR-0066)';
COMMENT ON COLUMN election.min_counted IS 'Minimum counted ballots for decryption; CHECK (min_counted >= 1); protocol floor open (BA-22)';
COMMENT ON COLUMN election.max_ballots_per_leaf IS 'Ballot cap per credential, rejected ones included; CHECK (max_ballots_per_leaf >= 1) (BA-20)';
COMMENT ON COLUMN election.dkg_round_secs IS 'Length of each DKG round (BA-16); must exceed the chain''s forced-inclusion delay, checked by Core-API';
COMMENT ON COLUMN election.verification_window_secs IS 'Time after the end in which every ballot must get a final status (BA-16)';
COMMENT ON COLUMN election.attestation_window_secs IS 'Time after postTally for q tally attestations (BA-16)';
COMMENT ON COLUMN election.decryption_window_secs IS 'Time after the decryption window opens for t partials (BA-16)';
COMMENT ON COLUMN election.result_window_secs IS 'Time after the decryption window ends for q result attestations (BA-16)';
COMMENT ON COLUMN election.registration_mode IS 'Default interface_or_token (BA-18)';
COMMENT ON COLUMN election.report_invalid IS 'Whether the result includes the invalid-ballot count (BA-04)';
COMMENT ON COLUMN election.mapping_retention_days IS 'Days after Finished before the identity mapping is erased; 0 = at Finished (BA-19)';
COMMENT ON COLUMN election.target IS 'evm or none (no-chain mode)';
COMMENT ON COLUMN election.chain_id IS 'Required when target = evm';
COMMENT ON COLUMN election.deployer_id IS 'DSC funding it; required when target = evm';
COMMENT ON COLUMN election.current_attempt_id IS 'The latest attempt';
COMMENT ON COLUMN election.created_at IS 'Creation time';
COMMENT ON COLUMN election.updated_at IS 'Last update time';

COMMENT ON TABLE election_attempt IS 'One run of an election (BA-15). Core-owned state plus mirrored references.';
COMMENT ON COLUMN election_attempt.id IS 'Primary key';
COMMENT ON COLUMN election_attempt.election_id IS 'Parent election';
COMMENT ON COLUMN election_attempt.attempt_no IS '1, 2, ...; unique with election_id';
COMMENT ON COLUMN election_attempt.state IS 'Current state';
COMMENT ON COLUMN election_attempt.bbsc_address IS 'BBSC address (20 bytes); set when deployed (known in advance via CREATE2)';
COMMENT ON COLUMN election_attempt.eligibility_root IS 'Eligibility Merkle root (32 bytes); set when participants are frozen at Starting';
COMMENT ON COLUMN election_attempt.leaf_list_ref IS 'BlobRef of the published leaf list';
COMMENT ON COLUMN election_attempt.tally_width IS 'W computed at Starting';
COMMENT ON COLUMN election_attempt.wasm_pins IS 'Module -> SHA-256 digests recorded on the BBSC';
COMMENT ON COLUMN election_attempt.protocol_version IS 'Protocol version recorded on the BBSC';
COMMENT ON COLUMN election_attempt.tfhe_version IS 'TFHE-rs version recorded on the BBSC';
COMMENT ON COLUMN election_attempt.tfhe_params IS 'TFHE parameter set recorded on the BBSC';
COMMENT ON COLUMN election_attempt.params_hash IS 'Hash (32 bytes) of the canonical ballot parameters, recorded on the BBSC';
COMMENT ON COLUMN election_attempt.zk_compute_load IS 'verify or proof, recorded on the BBSC (BA-09)';
COMMENT ON COLUMN election_attempt.backend_id IS 'DKG backend recorded on the BBSC; must be in a signed release manifest (BA-24)';
COMMENT ON COLUMN election_attempt.chain_permissioned IS 'Default false. True if the target chain is permissioned; the attempt then carries the label "no guarantee against the chain operator" (BA-10)';
COMMENT ON COLUMN election_attempt.archive_ref IS 'BlobRef of the archive of the attempt''s off-chain objects, exported at its terminal state (BA-11)';
COMMENT ON COLUMN election_attempt.failure_reason IS 'For failed (e.g. dkg_aborted, verification_timeout, attestation_timeout, invalid_partials) and for returns from Starting to Ready (funds timeout)';
COMMENT ON COLUMN election_attempt.excluded_authorities IS 'Authorities excluded at Starting with the Interface''s confirmation, and when it was given (BA-19)';
COMMENT ON COLUMN election_attempt.registration_stats_ref IS 'BlobRef of the published registration statistics (BA-18)';
COMMENT ON COLUMN election_attempt.registrations_reset IS 'Default false (always false for attempt 1). For later attempts: whether the Interface asked to reset registrations (BA-19)';
COMMENT ON COLUMN election_attempt.state_changed_at IS 'Time of the last state change';
COMMENT ON COLUMN election_attempt.created_at IS 'Creation time';
COMMENT ON COLUMN election_attempt.updated_at IS 'Last update time';

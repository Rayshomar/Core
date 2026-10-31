-- Participants, eligibility and tokens: participant, eligibility, registration_token, api_key
-- (db/Design.md §3, §4.5, §4.6, §4.14, §4.18).

CREATE TYPE participant_role AS ENUM ('voter', 'authority');
CREATE TYPE credential_kind AS ENUM ('p256', 'secp256k1', 'eoa');
CREATE TYPE registration_channel AS ENUM ('interface', 'token');

-- 4.5 participant
CREATE TABLE participant (
    id uuid PRIMARY KEY,
    election_id uuid NOT NULL REFERENCES election (id),
    external_id text NOT NULL,
    role participant_role NOT NULL,
    weight bigint NOT NULL DEFAULT 1,
    credential_kind credential_kind,
    credential bytea,
    pop bytea,
    pop_attempt_no integer,
    replacement_auth bytea,
    registered_via registration_channel,
    registered_at timestamptz,
    party_index smallint,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    -- The same external ID may be a voter and an authority: two rows (eligibility §1).
    CONSTRAINT participant_election_external_role_key UNIQUE (election_id, external_id, role),
    CONSTRAINT participant_weight_min CHECK (weight >= 0),
    -- The credential is set iff its kind is: 64 bytes for p256, 20 for secp256k1 and eoa.
    CONSTRAINT participant_credential_kind_len CHECK (
        (credential IS NULL AND credential_kind IS NULL)
        OR (credential IS NOT NULL AND credential_kind IS NOT NULL
            AND octet_length(credential) = CASE credential_kind WHEN 'p256' THEN 64 ELSE 20 END)
    )
);
CREATE UNIQUE INDEX participant_election_credential_key
    ON participant (election_id, credential) WHERE credential IS NOT NULL;

-- 4.6 eligibility
CREATE TABLE eligibility (
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    participant_id uuid NOT NULL REFERENCES participant (id),
    leaf bytea NOT NULL,
    leaf_index integer NOT NULL,
    proof bytea[] NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (attempt_id, participant_id),
    CONSTRAINT eligibility_attempt_leaf_key UNIQUE (attempt_id, leaf),
    CONSTRAINT eligibility_leaf_len CHECK (octet_length(leaf) = 32)
);

-- 4.18 registration_token
CREATE TABLE registration_token (
    id uuid PRIMARY KEY,
    participant_id uuid NOT NULL REFERENCES participant (id),
    token_hash bytea NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT registration_token_token_hash_len CHECK (octet_length(token_hash) = 32)
);

-- 4.14 api_key
CREATE TABLE api_key (
    id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    participant_id uuid NOT NULL REFERENCES participant (id),
    key_hash bytea NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    last_used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT api_key_key_hash_len CHECK (octet_length(key_hash) = 32)
);

-- Comments
COMMENT ON TABLE participant IS 'A voter or authority of an election, by opaque ID, with their credential. Core-owned.';
COMMENT ON COLUMN participant.id IS 'Primary key';
COMMENT ON COLUMN participant.election_id IS 'Election';
COMMENT ON COLUMN participant.external_id IS 'Opaque voter/authority ID from the Interface; unique with (election_id, role). The same external ID may be both a voter and an authority, as two rows with separate credentials';
COMMENT ON COLUMN participant.role IS 'Voter or authority';
COMMENT ON COLUMN participant.weight IS 'Default 1; used by weighted ballot types; 0 for authorities';
COMMENT ON COLUMN participant.credential_kind IS 'Null until registered; set iff credential is set';
COMMENT ON COLUMN participant.credential IS 'SPK (64 bytes) or address (20 bytes); unique per election when not null';
COMMENT ON COLUMN participant.pop IS 'Proof of possession that was verified';
COMMENT ON COLUMN participant.pop_attempt_no IS 'Attempt number the PoP was made for; carried-over credentials keep it (BA-18)';
COMMENT ON COLUMN participant.replacement_auth IS 'Signature by the previous credential that authorized the latest replacement, if any (BA-18)';
COMMENT ON COLUMN participant.registered_via IS 'How the current credential was registered';
COMMENT ON COLUMN participant.registered_at IS 'Last registration time';
COMMENT ON COLUMN participant.party_index IS 'Authorities only: index in the key-holder list';
COMMENT ON COLUMN participant.created_at IS 'Creation time';
COMMENT ON COLUMN participant.updated_at IS 'Last update time';

COMMENT ON TABLE eligibility IS 'Each included participant''s leaf and Merkle proof for one attempt. Core-owned, root mirrored. Written once, when participants are frozen at Starting.';
COMMENT ON COLUMN eligibility.attempt_id IS 'Primary key, part 1';
COMMENT ON COLUMN eligibility.participant_id IS 'Primary key, part 2';
COMMENT ON COLUMN eligibility.leaf IS 'Leaf hash (32 bytes); unique per attempt';
COMMENT ON COLUMN eligibility.leaf_index IS 'Position in the sorted leaf list';
COMMENT ON COLUMN eligibility.proof IS 'Sibling hashes';
COMMENT ON COLUMN eligibility.created_at IS 'Creation time';

COMMENT ON TABLE registration_token IS 'One-time tokens for direct registration, e.g. from rayshomar-cli (BA-18). Core-owned.';
COMMENT ON COLUMN registration_token.id IS 'Primary key';
COMMENT ON COLUMN registration_token.participant_id IS 'The participant the token registers';
COMMENT ON COLUMN registration_token.token_hash IS 'Hash (32 bytes) of the token; the token itself is never stored';
COMMENT ON COLUMN registration_token.expires_at IS 'Expiry time';
COMMENT ON COLUMN registration_token.used_at IS 'Set on first (and only) use';
COMMENT ON COLUMN registration_token.created_at IS 'Creation time';

COMMENT ON TABLE api_key IS 'Time-limited bundler API keys. Core-owned.';
COMMENT ON COLUMN api_key.id IS 'Primary key';
COMMENT ON COLUMN api_key.attempt_id IS 'Scope: attempt';
COMMENT ON COLUMN api_key.participant_id IS 'Scope: credential holder';
COMMENT ON COLUMN api_key.key_hash IS 'Hash (32 bytes) of the key; the key itself is never stored';
COMMENT ON COLUMN api_key.expires_at IS 'Expiry time';
COMMENT ON COLUMN api_key.revoked_at IS 'Revocation time';
COMMENT ON COLUMN api_key.last_used_at IS 'Last use time';
COMMENT ON COLUMN api_key.created_at IS 'Creation time';

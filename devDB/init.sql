CREATE TABLE election (
    id SERIAL PRIMARY KEY,
    external_election_id INTEGER NOT NULL,
    election_type INTEGER NOT NULL,
    specification JSONB NOT NULL,
    public_key BYTEA NOT NULL,
    secret_key BYTEA NOT NULL,
    server_key BYTEA NOT NULL,
    crs BYTEA NOT NULL,
    cipher_sum BYTEA,
    results JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)

CREATE TABLE vote (
    id SERIAL PRIMARY KEY,
    election_id INTEGER NOT NULL REFERENCES election(id) ON DELETE CASCADE,
    external_voter_id INTEGER NOT NULL,
    encrypted_vote BYTEA NOT NULL,
    share_count INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- [SM-06] [SM-07] The restart state can recover Core's share, so it has the same
-- encryption and backup boundary. Only the secret schema references this table.
CREATE TABLE core_secret.dkg_snapshot (
    attempt_id uuid PRIMARY KEY REFERENCES public.election_attempt (id),
    data bytea NOT NULL,
    hash bytea NOT NULL CHECK (octet_length(hash) = 32),
    kek_id text NOT NULL
);

COMMENT ON TABLE core_secret.dkg_snapshot IS 'Core''s authenticated, KEK-wrapped DKG restart state. Excluded from logical backups and removed with share persistence or terminal cleanup ([SM-06], [SM-07], [SM-08]).';
COMMENT ON COLUMN core_secret.dkg_snapshot.attempt_id IS 'Attempt and primary key. Deleting an attempt with a snapshot fails';
COMMENT ON COLUMN core_secret.dkg_snapshot.data IS 'Restart state wrapped by the external KEK and bound to the attempt, session, party and backend';
COMMENT ON COLUMN core_secret.dkg_snapshot.hash IS 'Keccak-256 of the wrapped restart state (32 bytes)';
COMMENT ON COLUMN core_secret.dkg_snapshot.kek_id IS 'Public identifier of the external KEK used to wrap the restart state';

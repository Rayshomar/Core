-- Key material: key_kind, key_material (public objects), and Core's DSK share in its own schema
-- core_secret, which backup jobs exclude (db/Design.md §3, §4.10, BA-07, ADR-0066 point 4).

CREATE TYPE key_kind AS ENUM ('ek', 'evk', 'crs', 'vk');

-- 4.10 key_material
CREATE TABLE key_material (
    id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    kind key_kind NOT NULL,
    party_index smallint,
    hash bytea NOT NULL,
    ref jsonb,
    data bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- One EK, EvK and CRS per attempt, one VK per party (a null party_index counts as one value).
    CONSTRAINT key_material_attempt_kind_party_key
        UNIQUE NULLS NOT DISTINCT (attempt_id, kind, party_index),
    CONSTRAINT key_material_party_index_iff_vk CHECK ((party_index IS NOT NULL) = (kind = 'vk')),
    CONSTRAINT key_material_hash_len CHECK (octet_length(hash) = 32)
);

-- 4.10 core_secret.dsk_share. [SM-07]: the share lives only in this schema, and nothing outside it
-- depends on it, so `pg_dump --exclude-schema=core_secret` dumps and restores (db/README.md §5).
CREATE SCHEMA core_secret;

CREATE TABLE core_secret.dsk_share (
    -- [SM-02]: one share per attempt. No ON DELETE action: an attempt with a share is never
    -- deleted by a silent cascade.
    attempt_id uuid PRIMARY KEY REFERENCES public.election_attempt (id),
    party_index smallint NOT NULL,
    hash bytea NOT NULL,
    data bytea,
    kek_id text NOT NULL,
    destroyed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT dsk_share_hash_len CHECK (octet_length(hash) = 32),
    CONSTRAINT dsk_share_data_null_iff_destroyed CHECK ((data IS NULL) = (destroyed_at IS NOT NULL))
);

-- Comments
COMMENT ON TABLE key_material IS 'Public key material of an attempt: EK, EvK, CRS and the verification keys. Mirror. Written at the end of the DKG (Starting). Unique per (attempt, kind, party). Core''s DSK share is not here but in core_secret.dsk_share (BA-07).';
COMMENT ON COLUMN key_material.id IS 'Primary key';
COMMENT ON COLUMN key_material.attempt_id IS 'Attempt';
COMMENT ON COLUMN key_material.kind IS 'EK, EvK, CRS or VK_k';
COMMENT ON COLUMN key_material.party_index IS 'Key holder of a VK; set exactly for kind vk';
COMMENT ON COLUMN key_material.hash IS 'Hash recorded on the BBSC (32 bytes)';
COMMENT ON COLUMN key_material.ref IS 'BlobRef: where the public object lives';
COMMENT ON COLUMN key_material.data IS 'Cached public object; may be purged at any time and re-fetched by ref';
COMMENT ON COLUMN key_material.created_at IS 'Creation time';

COMMENT ON SCHEMA core_secret IS 'Core''s DSK share. Never in a DB backup: backup jobs exclude this schema, and nothing outside it depends on it (BA-07, ADR-0066 point 4, [SM-07]). Physical backups, WAL archives, snapshots and replicas still copy it (db/README.md §5).';
COMMENT ON TABLE core_secret.dsk_share IS 'Core-API''s own DSK share, envelope-encrypted. Core-owned. Written at the end of the DKG (Starting); data set to NULL and destroyed_at set at Finished, Cancelled or Failed. At most one per attempt ([SM-02]).';
COMMENT ON COLUMN core_secret.dsk_share.attempt_id IS 'Primary key; attempt. Deleting an attempt that has a share fails';
COMMENT ON COLUMN core_secret.dsk_share.party_index IS 'Core-API''s key-holder index (party n)';
COMMENT ON COLUMN core_secret.dsk_share.hash IS 'Hash of the share''s ciphertext (32 bytes)';
COMMENT ON COLUMN core_secret.dsk_share.data IS 'The envelope-encrypted share (wrap format: src/Design.md §8); NULL exactly when destroyed';
COMMENT ON COLUMN core_secret.dsk_share.kek_id IS 'Public name of the key-encryption key that sealed the share (src/Design.md §8)';
COMMENT ON COLUMN core_secret.dsk_share.destroyed_at IS 'When the share was crypto-shredded; set exactly when data is NULL';
COMMENT ON COLUMN core_secret.dsk_share.created_at IS 'Creation time';

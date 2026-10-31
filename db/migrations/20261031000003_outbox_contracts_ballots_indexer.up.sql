-- Outbox, contracts, ballots and indexer: chain_tx, contract, attempt_contract, ballot,
-- indexer_cursor (db/Design.md §3, §4.7, §4.8, §4.12, §4.13). chain_tx comes before ballot
-- (ballot.verification_tx_id).

CREATE TYPE tx_status AS ENUM ('pending', 'sent', 'mined', 'confirmed', 'failed', 'replaced');
CREATE TYPE contract_kind AS ENUM ('bbsc', 'sac', 'psc');
CREATE TYPE ballot_source AS ENUM ('core_bundler', 'external');
CREATE TYPE ballot_status AS ENUM (
    'staged', 'submitted', 'on_chain', 'verified', 'rejected', 'skipped', 'failed'
);

-- 4.12 chain_tx
CREATE TABLE chain_tx (
    id uuid PRIMARY KEY,
    chain_id bigint NOT NULL,
    attempt_id uuid REFERENCES election_attempt (id),
    purpose text NOT NULL,
    from_address bytea NOT NULL,
    to_address bytea NOT NULL,
    calldata bytea NOT NULL,
    value numeric NOT NULL,
    nonce bigint,
    gas jsonb,
    status tx_status NOT NULL,
    tx_hash bytea,
    tries integer NOT NULL DEFAULT 0,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chain_tx_from_address_len CHECK (octet_length(from_address) = 20),
    CONSTRAINT chain_tx_to_address_len CHECK (octet_length(to_address) = 20),
    CONSTRAINT chain_tx_tx_hash_len CHECK (octet_length(tx_hash) = 32),
    CONSTRAINT chain_tx_value_min CHECK (value >= 0),
    CONSTRAINT chain_tx_tries_min CHECK (tries >= 0)
);
CREATE UNIQUE INDEX chain_tx_chain_from_nonce_key
    ON chain_tx (chain_id, from_address, nonce) WHERE nonce IS NOT NULL;

-- 4.7 contract and attempt_contract
CREATE TABLE contract (
    id uuid PRIMARY KEY,
    deployer_id uuid NOT NULL REFERENCES deployer (id),
    kind contract_kind NOT NULL,
    chain_id bigint NOT NULL,
    address bytea NOT NULL,
    version text NOT NULL,
    deploy_tx bytea,
    deployed_block bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT contract_chain_address_key UNIQUE (chain_id, address),
    CONSTRAINT contract_address_len CHECK (octet_length(address) = 20),
    CONSTRAINT contract_deploy_tx_len CHECK (octet_length(deploy_tx) = 32)
);

CREATE TABLE attempt_contract (
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    contract_id uuid NOT NULL REFERENCES contract (id),
    PRIMARY KEY (attempt_id, contract_id)
);

-- 4.8 ballot
CREATE TABLE ballot (
    id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL REFERENCES election_attempt (id),
    leaf bytea NOT NULL,
    participant_id uuid REFERENCES participant (id),
    board_index bigint,
    payload_hash bytea NOT NULL,
    payload bytea,
    payload_ref jsonb,
    source ballot_source NOT NULL,
    status ballot_status NOT NULL,
    reject_reason text,
    user_op_hash bytea,
    tx_hash bytea,
    block_number bigint,
    log_index integer,
    skip_witness_index bigint,
    verification_tx_id uuid REFERENCES chain_tx (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ballot_leaf_len CHECK (octet_length(leaf) = 32),
    CONSTRAINT ballot_payload_hash_len CHECK (octet_length(payload_hash) = 32),
    CONSTRAINT ballot_user_op_hash_len CHECK (octet_length(user_op_hash) = 32),
    CONSTRAINT ballot_tx_hash_len CHECK (octet_length(tx_hash) = 32)
);
CREATE UNIQUE INDEX ballot_attempt_board_index_key
    ON ballot (attempt_id, board_index) WHERE board_index IS NOT NULL;
CREATE INDEX ballot_attempt_status_idx ON ballot (attempt_id, status);
CREATE INDEX ballot_attempt_leaf_idx ON ballot (attempt_id, leaf);

-- 4.13 indexer_cursor
CREATE TABLE indexer_cursor (
    chain_id bigint NOT NULL,
    contract_address bytea NOT NULL,
    last_block bigint NOT NULL,
    last_block_hash bytea NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, contract_address),
    CONSTRAINT indexer_cursor_contract_address_len CHECK (octet_length(contract_address) = 20),
    CONSTRAINT indexer_cursor_last_block_hash_len CHECK (octet_length(last_block_hash) = 32)
);

-- Comments
COMMENT ON TABLE chain_tx IS 'Transaction outbox: every transaction Core sends, so work survives crashes and nonces stay consistent. Core-owned. Enqueued inside the transition''s DB transaction; finished rows are kept for audit.';
COMMENT ON COLUMN chain_tx.id IS 'Primary key';
COMMENT ON COLUMN chain_tx.chain_id IS 'Chain the transaction is sent to';
COMMENT ON COLUMN chain_tx.attempt_id IS 'Related attempt, if any';
COMMENT ON COLUMN chain_tx.purpose IS 'e.g. deploy_election, post_verification, post_tally';
COMMENT ON COLUMN chain_tx.from_address IS 'Operator account (20 bytes)';
COMMENT ON COLUMN chain_tx.to_address IS 'Target (20 bytes)';
COMMENT ON COLUMN chain_tx.calldata IS 'Transaction calldata';
COMMENT ON COLUMN chain_tx.value IS 'Native value (usually 0)';
COMMENT ON COLUMN chain_tx.nonce IS 'Assigned when sent; unique with (chain_id, from_address)';
COMMENT ON COLUMN chain_tx.gas IS 'Limits and fees used, including bumps';
COMMENT ON COLUMN chain_tx.status IS 'Transaction status';
COMMENT ON COLUMN chain_tx.tx_hash IS 'Latest hash (32 bytes)';
COMMENT ON COLUMN chain_tx.tries IS 'Send attempts';
COMMENT ON COLUMN chain_tx.last_error IS 'Last send error';
COMMENT ON COLUMN chain_tx.created_at IS 'Creation time';
COMMENT ON COLUMN chain_tx.updated_at IS 'Last update time';

COMMENT ON TABLE contract IS 'Deployed BBSC/SAC/PSC contracts. Mirror. Inserted when deployments confirm (Starting); never deleted.';
COMMENT ON COLUMN contract.id IS 'Primary key';
COMMENT ON COLUMN contract.deployer_id IS 'Deploying DSC';
COMMENT ON COLUMN contract.kind IS 'BBSC, SAC or PSC';
COMMENT ON COLUMN contract.chain_id IS 'Chain; unique with address';
COMMENT ON COLUMN contract.address IS 'Contract address (20 bytes); unique with chain_id';
COMMENT ON COLUMN contract.version IS 'Contract version';
COMMENT ON COLUMN contract.deploy_tx IS 'Deployment transaction (32 bytes)';
COMMENT ON COLUMN contract.deployed_block IS 'Block of the deployment';
COMMENT ON COLUMN contract.created_at IS 'Creation time';

COMMENT ON TABLE attempt_contract IS 'Links an attempt to its BBSC and to the SACs/PSC it uses. Mirror.';
COMMENT ON COLUMN attempt_contract.attempt_id IS 'Primary key, part 1';
COMMENT ON COLUMN attempt_contract.contract_id IS 'Primary key, part 2';

COMMENT ON TABLE ballot IS 'Every ballot of an attempt, from staging through verification. Mirror, plus staging. Status flow: staged, submitted, on_chain, then verified, rejected or skipped, which mirror the BBSC''s final statuses and never change (BA-20). failed means it never reached the chain. External ballots start at on_chain.';
COMMENT ON COLUMN ballot.id IS 'Primary key';
COMMENT ON COLUMN ballot.attempt_id IS 'Attempt';
COMMENT ON COLUMN ballot.leaf IS 'Submitting credential''s leaf (32 bytes)';
COMMENT ON COLUMN ballot.participant_id IS 'Resolved from leaf';
COMMENT ON COLUMN ballot.board_index IS 'Index on the BBSC; unique per attempt when set';
COMMENT ON COLUMN ballot.payload_hash IS 'keccak256 of the ballot bytes (32 bytes)';
COMMENT ON COLUMN ballot.payload IS 'Cached ballot bytes (purgeable once on chain or DA)';
COMMENT ON COLUMN ballot.payload_ref IS 'BlobRef: where the bytes live';
COMMENT ON COLUMN ballot.source IS 'Through Core''s bundler or external (self-pay / other bundler)';
COMMENT ON COLUMN ballot.status IS 'Ballot status (BA-20)';
COMMENT ON COLUMN ballot.reject_reason IS 'For rejected / failed';
COMMENT ON COLUMN ballot.user_op_hash IS 'Aided path (32 bytes)';
COMMENT ON COLUMN ballot.tx_hash IS 'Inclusion: transaction hash (32 bytes)';
COMMENT ON COLUMN ballot.block_number IS 'Inclusion: block number';
COMMENT ON COLUMN ballot.log_index IS 'Inclusion: log index';
COMMENT ON COLUMN ballot.skip_witness_index IS 'For skipped: board index of the newer verified ballot of the same leaf (BA-20)';
COMMENT ON COLUMN ballot.verification_tx_id IS 'Transaction that posted the status';
COMMENT ON COLUMN ballot.created_at IS 'Creation time';
COMMENT ON COLUMN ballot.updated_at IS 'Last update time';

COMMENT ON TABLE indexer_cursor IS 'Indexer progress per chain and contract. Core-owned.';
COMMENT ON COLUMN indexer_cursor.chain_id IS 'Primary key, part 1';
COMMENT ON COLUMN indexer_cursor.contract_address IS 'Primary key, part 2 (20 bytes)';
COMMENT ON COLUMN indexer_cursor.last_block IS 'Last fully processed block';
COMMENT ON COLUMN indexer_cursor.last_block_hash IS 'For reorg detection (32 bytes)';
COMMENT ON COLUMN indexer_cursor.updated_at IS 'Last update time';

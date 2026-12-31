//! Pending #41 ballot conformance in the optimized Core test job.
//! Run `cargo test -p rayshomar-core --release --features insecure-dev --test scheduler dkg_suite::ballots`.

mod cli;
mod client;
mod finishing;
mod intake;
mod receipt;
mod worker;

// Share the protocol's key fixture without enabling its test-keys feature in the default
// workspace tests, where it would pull in the long-running tally suite.
#[allow(dead_code)]
#[path = "../../../protocol/src/fhe/test_keys.rs"]
mod test_keys;

use std::sync::OnceLock;

use axum::http::StatusCode;
use protocol::ballot::Params as BallotParams;
use protocol::board::Ballot;
use protocol::fhe::{
    BallotShape, ElectionContext, ElectionKeys, EntryKind, read_ballot, safe_serialize,
    verify_ballot,
};
use protocol::signature::{eth_signed_message_hash, recover};
use rayshomar_core::http::router;
use rayshomar_core::workers::verifier::Verifier;
use serde_json::json;
use tfhe::prelude::CiphertextList;
use tfhe::zk::ZkComputeLoad;

use super::*;

const TFHE: TfheParams = TfheParams::V1;
const CANDIDATES: u16 = 2;
const VOTER: usize = 0;
const VERIFY_WINDOW: i64 = 3600;

fn choices() -> SingleChoice {
    SingleChoiceJson {
        candidates: CANDIDATES,
        allow_blank: false,
        weighting: Weighting::None,
    }
    .try_into()
    .unwrap()
}

struct Keys {
    tfhe: test_keys::TestKeys,
    ek: Vec<u8>,
    crs: Vec<u8>,
    evk: Bytes,
    publication: PublishedKeys,
}

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let bits = crs_max_bits(TFHE, &choices().shape()).unwrap();
        let tfhe = test_keys::TestKeys::generate(TFHE, bits);
        let ek = safe_serialize(&tfhe.ek).unwrap();
        let crs = safe_serialize(&tfhe.crs).unwrap();
        let evk: Bytes = safe_serialize(&tfhe.evk).unwrap().into();
        let publication = PublishedKeys {
            ek: reference(&ek, false),
            crs: reference(&crs, false),
            evk: BlobRef {
                uri: artifact_uri(keccak256(&evk)),
                ..reference(&evk, true)
            },
            ..fixtures::keys()
        };
        Keys {
            tfhe,
            ek,
            crs,
            evk,
            publication,
        }
    })
}

fn context(attempt: AttemptId) -> ElectionContext {
    let keys = &keys().publication;
    let params = BallotParams::SingleChoice(choices());
    ElectionContext {
        chain_id: U256::ZERO,
        bbsc_address: attempt.board_id(),
        attempt: 1,
        ballot_type: params.id().into(),
        params_hash: params.params_hash(),
        ek_hash: keys.ek.hash,
        crs_hash: keys.crs.hash,
        evk_hash: keys.evk.hash,
        tfhe_params: TFHE,
        revote_policy: 1,
        storage_strategy: 1,
        tally_width: 8,
    }
}

fn metadata(ctx: &ElectionContext, voter: B256) -> Vec<u8> {
    ballot_metadata(ctx.chain_id, ctx.bbsc_address, voter)
}

type MirrorRow = (i64, Vec<u8>, Vec<u8>, String, Option<String>);

struct ElectionFixture {
    ceremony: Ceremony,
    lifecycle: Lifecycle,
    scheduler: Scheduler,
    coordinator: Arc<Coordinator>,
    proofs: Vec<Vec<B256>>,
    context: ElectionContext,
    end: i64,
}

impl ElectionFixture {
    async fn open(db: &PgPool, cap: i16) -> Self {
        Self::open_with_verification_window(db, cap, VERIFY_WINDOW as i32).await
    }

    async fn open_with_verification_window(db: &PgPool, cap: i16, window: i32) -> Self {
        let c = Ceremony::new(db).await;
        let election = election_of(db, c.attempt.into()).await;
        let mut voters = vec![
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM participant WHERE election_id = $1 AND external_id = 'v1'",
            )
            .bind(election)
            .fetch_one(db)
            .await
            .unwrap(),
        ];
        for (index, signer) in c.cast.voters.iter().enumerate().skip(1) {
            voters.push(
                common::try_participant(
                    db,
                    election,
                    &format!("v{}", index + 1),
                    "voter",
                    Some(("secp256k1", signer.address().as_slice())),
                )
                .await
                .unwrap(),
            );
        }
        sqlx::query(
            "UPDATE election SET max_ballots_per_leaf = $2, verification_window_secs = $3 WHERE id = $1",
        )
            .bind(election)
            .bind(cap)
            .bind(window)
            .execute(db)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE election_attempt SET tfhe_params = $2, tfhe_version = '1.8.1' WHERE id = $1",
        )
        .bind(Uuid::from(c.attempt))
        .bind(TFHE.id())
        .execute(db)
        .await
        .unwrap();
        let engine = Lifecycle::no_chain_with_clock(
            db.clone(),
            c.cast.f.operator.clone(),
            B256::from(common::CORE_INSTANCE_ID),
            c.clock.clone(),
        );
        engine
            .run(c.attempt, Edge::Start, Actor::Core)
            .await
            .unwrap();

        // Use the signed publication and real key readers without repeating a DKG per test.
        let k = keys();
        c.board.publish_keys(k.publication.clone()).await.unwrap();
        c.artifacts.set(&k.publication.evk.uri, vec![k.evk.clone()]);
        for (kind, reference, data) in [
            ("ek", &k.publication.ek, Some(k.ek.as_slice())),
            ("crs", &k.publication.crs, Some(k.crs.as_slice())),
            ("evk", &k.publication.evk, None),
        ] {
            let value = json!({
                "strategy": reference.strategy, "hash": reference.hash,
                "size": reference.size, "uri": reference.uri,
            });
            sqlx::query(
                "INSERT INTO key_material (id, attempt_id, kind, hash, ref, data)
                 VALUES ($1, $2, $3::key_kind, $4, $5, $6)",
            )
            .bind(Uuid::now_v7())
            .bind(Uuid::from(c.attempt))
            .bind(kind)
            .bind(reference.hash.as_slice())
            .bind(value)
            .bind(data)
            .execute(db)
            .await
            .unwrap();
        }
        engine
            .run(c.attempt, Edge::Unlock, Actor::Core)
            .await
            .unwrap();

        let configuration = c.configuration().await;
        let context = ElectionContext {
            tally_width: configuration.config.tallyWidth,
            ..context(c.attempt)
        };
        assert_eq!(configuration.config.ballotParams.hash, context.params_hash);
        let mut proofs = Vec::new();
        for (index, voter) in voters.into_iter().enumerate() {
            let (leaf, proof): (Vec<u8>, Vec<Vec<u8>>) = sqlx::query_as(
                "SELECT leaf, proof FROM eligibility WHERE participant_id = $1 AND attempt_id = $2",
            )
            .bind(voter)
            .bind(Uuid::from(c.attempt))
            .fetch_one(db)
            .await
            .unwrap();
            assert_eq!(leaf, c.cast.leaf(rules::Actor::Voter(index)).as_slice());
            proofs.push(proof.iter().map(|s| B256::from_slice(s)).collect());
        }
        let end = configuration.config.endTime as i64;
        let (coordinator, _, _) = c.process(Arc::new(ShortDkg));
        let lifecycle = Lifecycle::no_chain_with_dkg(
            db.clone(),
            c.cast.f.operator.clone(),
            B256::from(common::CORE_INSTANCE_ID),
            c.clock.clone(),
            coordinator.clone(),
        );
        let scheduler = Scheduler::new(
            db.clone(),
            lifecycle.clone(),
            c.clock.clone(),
            Arc::new(NoTally),
        );
        Self {
            ceremony: c,
            lifecycle,
            scheduler,
            coordinator,
            proofs,
            context,
            end,
        }
    }

    fn voter(&self, voter: usize) -> B256 {
        self.ceremony.cast.leaf(rules::Actor::Voter(voter))
    }

    fn ciphertext(&self, voter: usize) -> Bytes {
        let k = keys();
        safe_serialize(&test_keys::ballot(
            &k.tfhe.ek,
            &k.tfhe.crs,
            &choices().shape(),
            &[0, 1],
            &metadata(&self.context, self.voter(voter)),
        ))
        .unwrap()
        .into()
    }

    fn wrong_shape(&self, voter: usize) -> Bytes {
        let k = keys();
        let shape = BallotShape(vec![EntryKind::Uint(4)]);
        safe_serialize(&test_keys::ballot(
            &k.tfhe.ek,
            &k.tfhe.crs,
            &shape,
            &[1],
            &metadata(&self.context, self.voter(voter)),
        ))
        .unwrap()
        .into()
    }

    fn submission(&self, voter: usize, ct: &[u8]) -> BallotSubmission {
        let actor = rules::Actor::Voter(voter);
        let mut b = rules::draft(&self.ceremony.cast, actor, self.proofs[voter].clone(), ct);
        let digest = no_chain_ballot_signature_hash(
            &metadata(&self.context, self.voter(voter)),
            keccak256(ct),
        );
        b.signature = self.ceremony.cast.voters[voter]
            .sign_hash(digest)
            .unwrap()
            .to_vec()
            .into();
        b
    }

    fn uri(&self) -> String {
        format!("/v1/attempts/{}/ballots", self.ceremony.attempt)
    }

    async fn app(&self) -> Router {
        router(
            common::state_with_operator_key(self.ceremony.db.clone(), fixtures::ANVIL_KEY_0)
                .await
                .with_lifecycle(self.lifecycle.clone()),
        )
    }

    fn at(&self, timestamp: i64) {
        self.ceremony.now.store(timestamp, Ordering::SeqCst);
    }

    fn worker(&self) -> Verifier {
        Verifier::new(
            self.ceremony.db.clone(),
            self.lifecycle.clone(),
            self.coordinator.clone(),
        )
    }

    async fn mirror(&self) -> Vec<MirrorRow> {
        sqlx::query_as(
            "SELECT board_index, leaf, payload_hash, status::text, reject_reason
             FROM ballot WHERE attempt_id = $1 ORDER BY board_index",
        )
        .bind(Uuid::from(self.ceremony.attempt))
        .fetch_all(&self.ceremony.db)
        .await
        .unwrap()
    }

    async fn snapshot(&self) -> (Vec<B256>, Vec<Value>) {
        let hashes = self
            .ceremony
            .board
            .log(0)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.entry_hash)
            .collect();
        let mirror = sqlx::query_scalar(
            "SELECT to_jsonb(b) FROM ballot b WHERE attempt_id = $1 ORDER BY board_index",
        )
        .bind(Uuid::from(self.ceremony.attempt))
        .fetch_all(&self.ceremony.db)
        .await
        .unwrap();
        (hashes, mirror)
    }
}

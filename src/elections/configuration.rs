//! The board's configuration of a frozen attempt ([DF-15], `contracts/Design.md` §2.1): what
//! `initialize` records, built from the election and the attempt only, so a start whose
//! `initialize` did not happen builds the same one again (`transitions` module docs).
//!
//! **Proposed** (#37, the owner confirms in the issue MR):
//! - `ballotParams` is the BlobRef of the parameter bytes ([BT-14]) under the election's storage
//!   strategy; `revotePolicy` `1` single, `2` last_counts; `zkComputeLoad` `2` (`Verify`, BA-09).
//! - A configured signed distribution supplies `protocolVersion` and `wasmDigests` [SM-11].
//! - No-chain attempts leave `dsc` and `sacs` empty (zero address, no SAC). `registrationStats` stays
//!   empty until #59 (D-07).
//! - With a configured DKG backend, Starting freezes its ID and TFHE pins before initialization.
//! - The party list: the authorities in `leaf_index` order (their `party_index`), each its leaf,
//!   kind and credential, then Core-API with leaf zero, kind 2 and its operator address.

use alloy_primitives::{Address, B256, FixedBytes};
use protocol::ballot::{Params, SingleChoice};
use protocol::board::Eligibility;
use protocol::encoding::{
    BlobRef, CredentialKind, Deadlines, ElectionConfig, Party, VerifierPolicy, election_ref,
};
use protocol::fhe::TfheParams;
use serde_json::Value;
use sqlx::PgConnection;
use sqlx::types::Json;
use uuid::Uuid;

use crate::dkg::TFHE_VERSION;
use crate::error::ApiError;
use crate::registry::freeze::{blob, kind_of, strategy_code};

/// What `initialize` takes: the configuration group, the party list, *t* and the eligibility
/// group.
pub type Initialize = (ElectionConfig, Vec<Party>, u8, Eligibility);

/// The columns of the election and the frozen attempt the configuration reads.
#[derive(sqlx::FromRow)]
struct Row {
    election_id: Uuid,
    attempt_no: i32,
    eligibility_root: Option<Vec<u8>>,
    leaf_list: Option<Vec<u8>>,
    tally_width: Option<i16>,
    wasm_pins: Option<Value>,
    backend_id: Option<String>,
    tfhe_params: Option<String>,
    tfhe_version: Option<String>,
    chain_permissioned: bool,
    name: String,
    ballot_type: String,
    ballot_params: Value,
    start_at: i64,
    end_at: i64,
    threshold: i16,
    revote_policy: String,
    storage_strategy: String,
    verifier_set: Json<Vec<String>>,
    attestations_required: i16,
    min_counted: i32,
    max_ballots_per_leaf: i16,
    dkg_round_secs: i32,
    verification_window_secs: i32,
    attestation_window_secs: i32,
    decryption_window_secs: i32,
    result_window_secs: i32,
    report_invalid: bool,
}

fn internal(message: &'static str) -> ApiError {
    ApiError::internal(std::io::Error::other(message))
}

fn int<T: TryFrom<i64>>(v: impl Into<i64>) -> Result<T, ApiError> {
    T::try_from(v.into()).map_err(|_| internal("a configuration value out of range"))
}

/// Freezes the backend and TFHE pins alongside eligibility, before the configuration is signed.
pub(super) async fn freeze_dkg(
    tx: &mut PgConnection,
    attempt: Uuid,
    backend: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE election_attempt SET backend_id = $2, tfhe_params = $3, tfhe_version = $4
         WHERE id = $1",
    )
    .bind(attempt)
    .bind(backend)
    .bind(TfheParams::V1.id())
    .bind(TFHE_VERSION)
    .execute(tx)
    .await
    .map_err(ApiError::internal)?;
    Ok(())
}

/// The configuration of the frozen `attempt` (module docs), signed by `operator`, with the
/// `electionRef` of `core_instance_id` ([DF-17]); an error if the attempt is not frozen.
pub async fn read(
    tx: &mut PgConnection,
    attempt: Uuid,
    operator: Address,
    core_instance_id: B256,
    registry: Option<&crate::wasm::Registry>,
) -> Result<Initialize, ApiError> {
    let r: Row = sqlx::query_as(
        "SELECT e.id AS election_id, a.attempt_no, a.eligibility_root, a.leaf_list,
                a.tally_width, a.wasm_pins, a.backend_id, a.tfhe_params, a.tfhe_version,
                a.chain_permissioned, e.name, e.ballot_type, e.ballot_params,
                EXTRACT(EPOCH FROM e.start_at)::bigint AS start_at,
                EXTRACT(EPOCH FROM e.end_at)::bigint AS end_at,
                e.threshold, e.revote_policy::text AS revote_policy,
                e.storage_strategy::text AS storage_strategy, e.verifier_set,
                e.attestations_required, e.min_counted, e.max_ballots_per_leaf,
                e.dkg_round_secs, e.verification_window_secs, e.attestation_window_secs,
                e.decryption_window_secs, e.result_window_secs, e.report_invalid
         FROM election_attempt a JOIN election e ON e.id = a.election_id WHERE a.id = $1",
    )
    .bind(attempt)
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    let (Some(root), Some(leaf_list), Some(width)) =
        (r.eligibility_root, r.leaf_list, r.tally_width)
    else {
        return Err(internal("the attempt is not frozen"));
    };

    let authorities: Vec<(Vec<u8>, String, Vec<u8>)> = sqlx::query_as(
        "SELECT l.leaf, p.credential_kind::text, p.credential
         FROM eligibility l JOIN participant p ON p.id = l.participant_id
         WHERE l.attempt_id = $1 AND p.role = 'authority' ORDER BY l.leaf_index",
    )
    .bind(attempt)
    .fetch_all(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    let voters: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM eligibility l JOIN participant p ON p.id = l.participant_id
         WHERE l.attempt_id = $1 AND p.role = 'voter'",
    )
    .bind(attempt)
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;

    let strategy = strategy_code(&r.storage_strategy)?;
    let ballot: SingleChoice =
        serde_json::from_value(r.ballot_params).map_err(ApiError::internal)?;
    let param_bytes = Params::SingleChoice(ballot).param_bytes();
    let verifiers = r
        .verifier_set
        .0
        .iter()
        .map(|v| v.parse::<Address>().map_err(ApiError::internal))
        .collect::<Result<Vec<_>, _>>()?;
    let mut config = ElectionConfig {
        electionRef: election_ref(
            core_instance_id,
            FixedBytes::from(r.election_id.into_bytes()),
            int(r.attempt_no)?,
        ),
        name: r.name,
        startTime: int(r.start_at)?,
        endTime: int(r.end_at)?,
        ballotTypeId: r.ballot_type,
        ballotParams: blob(strategy, &param_bytes),
        tallyWidth: int(width)?,
        revotePolicy: match r.revote_policy.as_str() {
            "single" => 1,
            "last_counts" => 2,
            _ => return Err(internal("unknown revote policy")),
        },
        storageStrategy: strategy,
        zkComputeLoad: 2,
        reportInvalid: r.report_invalid,
        coreOperator: operator,
        verifierPolicy: VerifierPolicy {
            verifiers,
            q: int(r.attestations_required)?,
            minCounted: int(r.min_counted)?,
        },
        maxBallotsPerLeaf: int(r.max_ballots_per_leaf)?,
        deadlines: Deadlines {
            dkgRoundSecs: int(r.dkg_round_secs)?,
            verificationWindowSecs: int(r.verification_window_secs)?,
            attestationWindowSecs: int(r.attestation_window_secs)?,
            decryptionWindowSecs: int(r.decryption_window_secs)?,
            resultWindowSecs: int(r.result_window_secs)?,
        },
        chainPermissioned: r.chain_permissioned,
        backendId: r.backend_id.unwrap_or_default(),
        tfheParams: r.tfhe_params.unwrap_or_default(),
        tfheVersion: r.tfhe_version.unwrap_or_default(),
        ..Default::default()
    };

    match (registry, r.wasm_pins) {
        (Some(release), Some(pins)) => release
            .apply(&pins, &mut config)
            .map_err(ApiError::internal)?,
        (None, None) => {} // Native-only no-chain deployment.
        _ => {
            return Err(internal(
                "the frozen WASM release is unavailable or changed",
            ));
        }
    }
    let authority_count = authorities.len();
    let mut parties = authorities
        .into_iter()
        .map(|(leaf, kind, credential)| {
            Ok(Party {
                leaf: B256::try_from(&leaf[..]).map_err(ApiError::internal)?,
                kind: kind_of(&kind)?.into(),
                credential: credential.into(),
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    parties.push(Party {
        leaf: B256::ZERO,
        kind: CredentialKind::Secp256k1.into(),
        credential: operator.to_vec().into(),
    });
    let eligibility = Eligibility {
        root: B256::try_from(&root[..]).map_err(ApiError::internal)?,
        leafList: blob(strategy, &leaf_list),
        registrationStats: BlobRef::default(),
        voterCount: int(voters)?,
        authorityCount: int(authority_count as i64)?,
    };
    Ok((config, parties, int(r.threshold)?, eligibility))
}

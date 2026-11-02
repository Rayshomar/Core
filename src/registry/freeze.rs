//! The freeze at Starting (eligibility §2–3, overview §8.3 step 2, ballot types §1.2): the
//! participants with a credential become the leaves of the attempt's eligibility tree, and the
//! leaf list, the tree's root, every proof, the party indexes and *W* are written once.
//!
//! **Proposed** (#37, the owner confirms in the issue MR), as `src/http/lifecycle.rs` states them:
//! - **Leaf weight:** a voter's stored `weight`, 0 for an authority.
//! - **Leaf list:** `protocol::merkle::encode_leaf_list` of the entries in `leaf_index` order (the
//!   sorted leaves), stored in `election_attempt.leaf_list`; its BlobRef has the election's
//!   storage strategy, the keccak256 and size of the bytes and an empty `uri`, and
//!   `leaf_list_ref` holds it as `{strategy, hash, size, uri}` with `hash` `0x` lowercase hex.
//! - **Party indexes:** the authorities in ascending leaf order get 1 … n−1; Core-API is party
//!   *n* and has no participant row.

use alloy_primitives::{B256, keccak256};
use protocol::ballot::{Params, SingleChoice, min_tally_width};
use protocol::encoding::{BlobRef, CredentialKind};
use protocol::merkle::{self, LeafEntry, MerkleTree, Role};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::ApiError;

/// The BlobRef code of a `storage_strategy` (data formats §4).
pub fn strategy_code(strategy: &str) -> Result<u8, ApiError> {
    match strategy {
        "calldata" => Ok(1),
        "storage" => Ok(2),
        "offchain" => Ok(3),
        _ => Err(ApiError::internal(std::io::Error::other(
            "unknown storage strategy",
        ))),
    }
}

/// The BlobRef of stored bytes: `strategy`, their keccak256 and size, an empty `uri` ([DF-05]).
pub fn blob(strategy: u8, bytes: &[u8]) -> BlobRef {
    BlobRef {
        strategy,
        hash: keccak256(bytes),
        size: bytes.len() as u64,
        uri: String::new(),
    }
}

/// The role of a stored `participant_role`.
pub fn role_of(role: &str) -> Result<Role, ApiError> {
    match role {
        "voter" => Ok(Role::Voter),
        "authority" => Ok(Role::Authority),
        _ => Err(ApiError::internal(std::io::Error::other("unknown role"))),
    }
}

/// The kind of a stored `credential_kind`.
pub fn kind_of(kind: &str) -> Result<CredentialKind, ApiError> {
    match kind {
        "p256" => Ok(CredentialKind::P256),
        "secp256k1" => Ok(CredentialKind::Secp256k1),
        "eoa" => Ok(CredentialKind::Eoa),
        _ => Err(ApiError::internal(std::io::Error::other(
            "unknown credential kind",
        ))),
    }
}

/// The leaf weight of a participant (module docs): the stored `weight` for a voter, 0 for an
/// authority.
pub fn leaf_weight(role: Role, weight: i64) -> Result<u64, ApiError> {
    match role {
        Role::Voter => u64::try_from(weight).map_err(ApiError::internal),
        Role::Authority => Ok(0),
    }
}

/// A participant with a credential, as the freeze reads it.
#[derive(sqlx::FromRow)]
struct Registered {
    id: Uuid,
    role: String,
    kind: String,
    credential: Vec<u8>,
    weight: i64,
}

/// One leaf of the tree with its participant.
struct Leaf {
    leaf: B256,
    entry: LeafEntry,
    participant: Uuid,
    role: Role,
}

/// Freezes the participants of `attempt` (module docs), in the start's transaction, which holds
/// the attempt row, so a registration either committed before and is a leaf, or sees `starting`
/// and is refused. Exactly the participants with a credential become leaves ([EL-10]): each gets
/// an `eligibility` row with its leaf, `leaf_index` and proof against `eligibility_root`. *W* is
/// `min_tally_width(N voter leaves, weight_max, value_max)` ([BT-10]); a *W* that cannot be
/// represented is a 409 `tally_width_unrepresentable` before anything is written.
pub async fn freeze(tx: &mut PgConnection, attempt: Uuid) -> Result<(), ApiError> {
    let (election, params, strategy): (Uuid, Value, String) = sqlx::query_as(
        "SELECT e.id, e.ballot_params, e.storage_strategy::text
         FROM election_attempt a JOIN election e ON e.id = a.election_id WHERE a.id = $1",
    )
    .bind(attempt)
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    // `single_choice/v1` is the only ballot type until M8 (D-07).
    let ballot: SingleChoice = serde_json::from_value(params).map_err(ApiError::internal)?;
    let strategy = strategy_code(&strategy)?;

    let registered: Vec<Registered> = sqlx::query_as(
        "SELECT id, role::text AS role, credential_kind::text AS kind, credential, weight
         FROM participant WHERE election_id = $1 AND credential IS NOT NULL",
    )
    .bind(election)
    .fetch_all(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    let mut leaves = registered
        .into_iter()
        .map(|r| {
            let role = role_of(&r.role)?;
            let kind = kind_of(&r.kind)?;
            let weight = leaf_weight(role, r.weight)?;
            Ok(Leaf {
                leaf: merkle::leaf(role, kind, &r.credential, weight),
                entry: LeafEntry {
                    role: role.into(),
                    kind: kind.into(),
                    credential: r.credential.into(),
                    weight,
                },
                participant: r.id,
                role,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    // `leaf_index` is the position in the sorted leaf list (eligibility §3).
    leaves.sort_by_key(|l| l.leaf);

    // [BT-10]: W from the voter leaves, before anything is written.
    let voters: Vec<u64> = leaves
        .iter()
        .filter(|l| l.role == Role::Voter)
        .map(|l| l.entry.weight)
        .collect();
    let weight_max = voters.iter().copied().max().unwrap_or(0);
    let width =
        min_tally_width(voters.len() as u64, weight_max, ballot.value_max()).map_err(|_| {
            ApiError::Refused {
                code: "tally_width_unrepresentable",
                message: "N · weight_max · value_max needs more than 64 bits".into(),
            }
        })?;

    let hashes: Vec<B256> = leaves.iter().map(|l| l.leaf).collect();
    let tree = MerkleTree::new(&hashes).map_err(ApiError::internal)?;
    let mut party_index: i16 = 0;
    // shortcut: one INSERT per leaf; batch them (UNNEST) when elections reach many thousands.
    for (i, l) in leaves.iter().enumerate() {
        let proof: Vec<Vec<u8>> = tree.proof(i).iter().map(|p| p.to_vec()).collect();
        sqlx::query(
            "INSERT INTO eligibility (attempt_id, participant_id, leaf, leaf_index, proof)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(attempt)
        .bind(l.participant)
        .bind(l.leaf.as_slice())
        .bind(i32::try_from(i).map_err(ApiError::internal)?)
        .bind(proof)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        if l.role == Role::Authority {
            party_index += 1;
            sqlx::query(
                "UPDATE participant SET party_index = $2, updated_at = now() WHERE id = $1",
            )
            .bind(l.participant)
            .bind(party_index)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
        }
    }

    let entries: Vec<LeafEntry> = leaves.into_iter().map(|l| l.entry).collect();
    let bytes = merkle::encode_leaf_list(&entries);
    let leaf_list = blob(strategy, &bytes);
    let leaf_list_ref = json!({
        "strategy": leaf_list.strategy,
        "hash": leaf_list.hash,
        "size": leaf_list.size,
        "uri": leaf_list.uri,
    });
    sqlx::query(
        "UPDATE election_attempt
         SET eligibility_root = $2, leaf_list = $3, leaf_list_ref = $4, tally_width = $5,
             params_hash = $6, updated_at = now()
         WHERE id = $1",
    )
    .bind(attempt)
    .bind(tree.root().as_slice())
    .bind(&bytes)
    .bind(leaf_list_ref)
    .bind(i16::try_from(width).map_err(ApiError::internal)?)
    .bind(Params::SingleChoice(ballot).params_hash().as_slice())
    .execute(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    Ok(())
}

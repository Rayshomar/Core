//! Participants in Ready (`src/Design.md` §3, §4, `db/Design.md` §4.5, eligibility §1): add,
//! remove and list voters and authorities by opaque external ID. Credential registration and
//! tokens are in [`crate::registration`]; the freeze at Starting, the tree and the proofs in
//! [`freeze`].
//!
//! **Proposed** (until `src/Design.md` §4 states them):
//! - A batch holds 1 to [`MAX_BATCH`] participants and is all-or-nothing. A `(external_id, role)`
//!   twice in the request or already in the election is a 409; removing one that is not in the
//!   election is a 404. Neither message names an ID.
//! - Add and remove need the current attempt in `ready` (409). The attempt row is share-locked
//!   until the commit, so it cannot leave `ready` in between.
//! - **Weight:** authorities 0; voters 1 while the ballot type's weighting is `none` (the only one
//!   until #58), otherwise at least 1. An omitted weight is the one that applies.
//! - **List:** keyset pagination on `participant_id` (UUID v7), `limit` 1 to [`MAX_PAGE`]
//!   ([`DEFAULT_PAGE`] by default), `after` the last ID of the previous page, `next` null on the
//!   last page. External IDs travel in JSON bodies, never in paths or query strings.

pub mod freeze;

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::elections::{Problems, db_kind, external_id};
use crate::error::ApiError;

/// The most participants one add or remove request holds.
pub const MAX_BATCH: usize = 1000;
/// The largest page of the list.
pub const MAX_PAGE: u32 = 1000;
/// The page size when `limit` is left out.
pub const DEFAULT_PAGE: u32 = 100;

/// A participant to add.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewParticipant {
    /// Opaque external ID, 1 to 128 printable ASCII characters ([DF-18]).
    pub external_id: String,
    /// `voter` or `authority`. The same external ID may be both, as two participants.
    pub role: String,
    /// Authorities 0; voters 1 while the ballot type's weighting is `none`, else at least 1.
    pub weight: Option<i64>,
}

/// A participant to remove.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParticipantRef {
    /// Opaque external ID ([DF-18]).
    pub external_id: String,
    /// `voter` or `authority`.
    pub role: String,
}

/// Body of `POST /v1/elections/{election_id}/participants`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddParticipants {
    /// 1 to 1000 participants.
    pub participants: Vec<NewParticipant>,
}

/// Body of `POST /v1/elections/{election_id}/participants/remove`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveParticipants {
    /// 1 to 1000 participants.
    pub participants: Vec<ParticipantRef>,
}

/// A participant as listed. The proof of possession is never part of it.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct Participant {
    /// UUID v7; the pagination cursor.
    #[schema(value_type = String)]
    pub participant_id: Uuid,
    /// The Interface's external ID.
    pub external_id: String,
    /// `voter` or `authority`.
    pub role: String,
    /// Weight of the participant's ballot.
    pub weight: i64,
    /// `p256`, `secp256k1` or `eoa`; null until a credential is registered.
    pub credential_kind: Option<String>,
    /// When the credential was last registered, Unix seconds; null until then.
    pub registered_at: Option<i64>,
}

/// One page of participants.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParticipantPage {
    /// Participants in `participant_id` order.
    pub participants: Vec<Participant>,
    /// The `after` of the next page; null on the last page.
    #[schema(value_type = Option<String>)]
    pub next: Option<Uuid>,
}

fn role(p: &mut Problems, field: String, given: &str) -> &'static str {
    match given {
        "voter" => "voter",
        "authority" => "authority",
        _ => {
            p.add(field, "must be voter or authority");
            "voter"
        }
    }
}

fn batch_size(p: &mut Problems, len: usize) {
    if len == 0 || len > MAX_BATCH {
        p.add(
            "participants",
            format!("must hold 1 to {MAX_BATCH} entries"),
        );
    }
}

/// Locks the election's current attempt against a state change until the commit and returns the
/// ballot type's weighting; 404 for no such election, 409 unless the attempt is `ready`.
async fn lock_ready(tx: &mut PgConnection, election: Uuid) -> Result<String, ApiError> {
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT a.state::text, e.ballot_params ->> 'weighting'
         FROM election e JOIN election_attempt a ON a.id = e.current_attempt_id
         WHERE e.id = $1 FOR SHARE OF a",
    )
    .bind(election)
    .fetch_optional(tx)
    .await
    .map_err(ApiError::internal)?;
    match row {
        None => Err(ApiError::NotFound("no such election".into())),
        Some((state, _)) if state != "ready" => Err(ApiError::Conflict(
            "the election's current attempt is not in ready".into(),
        )),
        Some((_, weighting)) => Ok(weighting.unwrap_or_else(|| "none".into())),
    }
}

fn distinct(keys: impl IntoIterator<Item = (String, &'static str)>) -> Result<(), ApiError> {
    let mut seen = HashSet::new();
    if keys.into_iter().all(|k| seen.insert(k)) {
        Ok(())
    } else {
        Err(ApiError::Conflict(
            "the request names a participant twice".into(),
        ))
    }
}

/// Adds the participants, all or none; returns how many.
pub async fn add(db: &PgPool, election: Uuid, body: &AddParticipants) -> Result<usize, ApiError> {
    let mut tx = db.begin().await.map_err(ApiError::internal)?;
    let weighting = lock_ready(&mut tx, election).await?;

    let mut p = Problems::default();
    batch_size(&mut p, body.participants.len());
    let mut keys = Vec::new();
    let mut weights = Vec::new();
    for (i, n) in body.participants.iter().enumerate() {
        let id = external_id(
            &mut p,
            format!("participants[{i}].external_id"),
            Some(&n.external_id),
        );
        let role = role(&mut p, format!("participants[{i}].role"), &n.role);
        let (fixed, min) = match (role, weighting.as_str()) {
            ("authority", _) => (Some(0), 0),
            (_, "none") => (Some(1), 1),
            _ => (None, 1),
        };
        let weight = n.weight.or(fixed).unwrap_or(1);
        if weight < min || fixed.is_some_and(|f| weight != f) {
            p.add(
                format!("participants[{i}].weight"),
                match fixed {
                    Some(f) => format!("must be {f} for this role and ballot type"),
                    None => format!("must be at least {min}"),
                },
            );
        }
        keys.push((id, role));
        weights.push(weight);
    }
    p.finish()?;
    distinct(keys.iter().cloned())?;

    let ids: Vec<Uuid> = keys.iter().map(|_| Uuid::now_v7()).collect();
    let external: Vec<&str> = keys.iter().map(|k| k.0.as_str()).collect();
    let roles: Vec<&str> = keys.iter().map(|k| k.1).collect();
    sqlx::query(
        "INSERT INTO participant (id, election_id, external_id, role, weight)
         SELECT u.id, $1, u.external_id, u.role::participant_role, u.weight
         FROM unnest($2::uuid[], $3::text[], $4::text[], $5::bigint[])
              AS u(id, external_id, role, weight)",
    )
    .bind(election)
    .bind(&ids)
    .bind(&external)
    .bind(&roles)
    .bind(&weights)
    .execute(&mut *tx)
    .await
    .map_err(|e| match db_kind(&e) {
        Some(sqlx::error::ErrorKind::UniqueViolation) => {
            ApiError::Conflict("a participant is already in the election".into())
        }
        _ => ApiError::internal(e),
    })?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(ids.len())
}

/// Removes the participants and their registration tokens, all or none; returns how many.
pub async fn remove(
    db: &PgPool,
    election: Uuid,
    body: &RemoveParticipants,
) -> Result<usize, ApiError> {
    let mut tx = db.begin().await.map_err(ApiError::internal)?;
    lock_ready(&mut tx, election).await?;

    let mut p = Problems::default();
    batch_size(&mut p, body.participants.len());
    let mut keys = Vec::new();
    for (i, n) in body.participants.iter().enumerate() {
        let id = external_id(
            &mut p,
            format!("participants[{i}].external_id"),
            Some(&n.external_id),
        );
        keys.push((id, role(&mut p, format!("participants[{i}].role"), &n.role)));
    }
    p.finish()?;
    distinct(keys.iter().cloned())?;

    let external: Vec<&str> = keys.iter().map(|k| k.0.as_str()).collect();
    let roles: Vec<&str> = keys.iter().map(|k| k.1).collect();
    let found: Vec<Uuid> = sqlx::query_scalar(
        "SELECT p.id FROM participant p
         JOIN unnest($2::text[], $3::text[]) AS u(external_id, role)
           ON p.external_id = u.external_id AND p.role = u.role::participant_role
         WHERE p.election_id = $1",
    )
    .bind(election)
    .bind(&external)
    .bind(&roles)
    .fetch_all(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    if found.len() != keys.len() {
        return Err(ApiError::NotFound(
            "a participant is not in the election".into(),
        ));
    }
    sqlx::query("DELETE FROM registration_token WHERE participant_id = ANY($1)")
        .bind(&found)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    sqlx::query("DELETE FROM participant WHERE id = ANY($1)")
        .bind(&found)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(found.len())
}

/// One page of the election's participants after `after`, optionally of one role.
pub async fn list(
    db: &PgPool,
    election: Uuid,
    after: Option<Uuid>,
    limit: u32,
    role: Option<&str>,
) -> Result<ParticipantPage, ApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM election WHERE id = $1)")
        .bind(election)
        .fetch_one(db)
        .await
        .map_err(ApiError::internal)?;
    if !exists {
        return Err(ApiError::NotFound("no such election".into()));
    }
    let mut participants: Vec<Participant> = sqlx::query_as(
        "SELECT id AS participant_id, external_id, role::text AS role, weight,
                credential_kind::text AS credential_kind,
                EXTRACT(EPOCH FROM registered_at)::bigint AS registered_at
         FROM participant
         WHERE election_id = $1 AND ($2::uuid IS NULL OR id > $2)
           AND ($3::text IS NULL OR role = $3::text::participant_role)
         ORDER BY id LIMIT $4",
    )
    .bind(election)
    .bind(after)
    .bind(role)
    .bind(i64::from(limit) + 1)
    .fetch_all(db)
    .await
    .map_err(ApiError::internal)?;
    let more = participants.len() > limit as usize;
    participants.truncate(limit as usize);
    let next = participants
        .last()
        .filter(|_| more)
        .map(|p| p.participant_id);
    Ok(ParticipantPage { participants, next })
}

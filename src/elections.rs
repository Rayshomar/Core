//! Organizations and elections in Ready (`src/Design.md` §3, §4, `db/Design.md` §4.1, §4.3,
//! §4.4, overview §8.2): create, read and edit the configuration of a `single_choice/v1` election
//! and its attempt 1.
//!
//! **Proposed** (until `src/Design.md` §4 states them):
//! - Timestamps are Unix seconds, `0` to [`MAX_TIMESTAMP`].
//! - **Validation** is a 422 `validation_failed` whose message lists every problem by field name;
//!   no value is echoed. External IDs are checked with [`ExternalId`] ([DF-18]), UUIDs, addresses
//!   and the other byte strings in their strict forms ([DF-19]).
//! - **Staging refusals** are a 422 whose code names the issue that lifts the refusal:
//!   `ballot_type_pending_58`, `revote_policy_pending_61`, `registration_mode_pending_59`,
//!   `storage_strategy_pending_56` and `target_pending_52`.
//! - **Defaults** (provisional, the lengths for development): see [`defaults`].
//! - The security guards on *t*, *q*, the verifier set and the deadlines are [`guards`], checked
//!   on every create and edit after the checks above.
//! - The attempt's transitions, the start guard included, are [`transitions`].

pub mod configuration;
pub mod guards;
pub mod transitions;

use std::fmt::Display;
use std::str::FromStr;

use alloy_primitives::Address;
use protocol::ballot::SingleChoice;
use protocol::ballot::single_choice::ID as SINGLE_CHOICE;
use protocol::ids::{ExternalId, StrictHex, Uuid7};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::error::ErrorKind;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;
use guards::GuardContext;

/// Provisional defaults of the fields a request may leave out. The five durations are short
/// development lengths, not the deadline schedule of BA-16.
pub mod defaults {
    /// `max_ballots_per_leaf`.
    pub const MAX_BALLOTS_PER_LEAF: i64 = 10;
    /// `min_counted`.
    pub const MIN_COUNTED: i64 = 1;
    /// `dkg_round_secs`: 10 minutes.
    pub const DKG_ROUND_SECS: i64 = 600;
    /// `verification_window_secs`: 1 hour.
    pub const VERIFICATION_WINDOW_SECS: i64 = 3600;
    /// `attestation_window_secs`: 1 hour.
    pub const ATTESTATION_WINDOW_SECS: i64 = 3600;
    /// `decryption_window_secs`: 1 hour.
    pub const DECRYPTION_WINDOW_SECS: i64 = 3600;
    /// `result_window_secs`: 1 hour.
    pub const RESULT_WINDOW_SECS: i64 = 3600;
    /// `registration_mode`.
    pub const REGISTRATION_MODE: &str = "interface_or_token";
    /// `report_invalid`.
    pub const REPORT_INVALID: bool = false;
    /// `mapping_retention_days`.
    pub const MAPPING_RETENTION_DAYS: i64 = 0;
}

/// The latest accepted `start_at` / `end_at`: 9999-12-31T23:59:59Z.
pub const MAX_TIMESTAMP: i64 = 253_402_300_799;

/// The request body of `POST /v1/elections` and `PATCH /v1/elections/{election_id}`.
///
/// A create needs `organization_id`, `external_id`, `name`, `ballot_type`, `ballot_params`,
/// `start_at`, `end_at`, `threshold`, `revote_policy`, `storage_strategy`, `verifier_set`,
/// `attestations_required` and `target`; the other fields have the provisional defaults below.
/// An edit carries only the fields to change; `organization_id` and `external_id` are immutable.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ElectionBody {
    /// The organization's `organization_id` (UUID v7). Create only.
    pub organization_id: Option<String>,
    /// Opaque external ID of the election, 1 to 128 printable ASCII characters ([DF-18]); unique
    /// per organization. Create only.
    pub external_id: Option<String>,
    /// Election title.
    pub name: Option<String>,
    /// Ballot type. Only `single_choice/v1` until #58.
    pub ballot_type: Option<String>,
    /// Parameters of the ballot type, e.g. `{"candidates": 3, "allow_blank": true, "weighting":
    /// "none"}`.
    #[schema(value_type = Option<Object>)]
    pub ballot_params: Option<Value>,
    /// Start of the voting window, Unix seconds.
    pub start_at: Option<i64>,
    /// End of the voting window, Unix seconds; after `start_at`.
    pub end_at: Option<i64>,
    /// *t*, the decryption threshold; at least 2.
    pub threshold: Option<i64>,
    /// `single`. `last_counts` is refused until #61.
    pub revote_policy: Option<String>,
    /// `calldata` or `storage`. `offchain` is refused until #56.
    pub storage_strategy: Option<String>,
    /// Addresses of the tally verifiers: `0x` and lowercase hex, or EIP-55 ([DF-19]); at least *q*
    /// distinct, non-zero addresses, never Core-API's operator address ([TD-03], [SM-16]); at most
    /// 64 entries (**Proposed**, [`guards::MAX_VERIFIERS`]).
    pub verifier_set: Option<Vec<String>>,
    /// *q*, the number of attestations; at least 2, or 1 with the `insecure-dev` backend ([TD-02]).
    pub attestations_required: Option<i64>,
    /// Provisional default 1; at least 1.
    pub min_counted: Option<i64>,
    /// Provisional default 10; at least 1.
    pub max_ballots_per_leaf: Option<i64>,
    /// Provisional default 600; above 10 for `none` ([SM-38]).
    pub dkg_round_secs: Option<i64>,
    /// Provisional default 3600; above 10 for `none` ([SM-38]).
    pub verification_window_secs: Option<i64>,
    /// Provisional default 3600; above 10 for `none` ([SM-38]).
    pub attestation_window_secs: Option<i64>,
    /// Provisional default 3600; above 10 for `none` ([SM-38]).
    pub decryption_window_secs: Option<i64>,
    /// Provisional default 3600; above 10 for `none` ([SM-38]).
    pub result_window_secs: Option<i64>,
    /// Provisional default `interface_or_token`. `token_only` is refused until #59.
    pub registration_mode: Option<String>,
    /// Provisional default false.
    pub report_invalid: Option<bool>,
    /// Provisional default 0; at least 0.
    pub mapping_retention_days: Option<i64>,
    /// `none` (no-chain mode, for development and tests only). `evm` is refused until #52.
    pub target: Option<String>,
}

/// The configuration of an election, as stored and returned.
#[derive(Clone, Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct Config {
    /// Election title.
    pub name: String,
    /// Ballot type, e.g. `single_choice/v1`.
    pub ballot_type: String,
    /// Parameters of the ballot type in their JSON view.
    #[schema(value_type = Object)]
    pub ballot_params: Value,
    /// Start of the voting window, Unix seconds.
    pub start_at: i64,
    /// End of the voting window, Unix seconds.
    pub end_at: i64,
    /// *t*.
    pub threshold: i16,
    /// `single` or `last_counts`.
    pub revote_policy: String,
    /// `calldata`, `storage` or `offchain`.
    pub storage_strategy: String,
    /// Verifier addresses, lowercase `0x` hex.
    #[sqlx(json)]
    pub verifier_set: Vec<String>,
    /// *q*.
    pub attestations_required: i16,
    /// Minimum counted ballots for decryption.
    pub min_counted: i32,
    /// Ballot cap per credential.
    pub max_ballots_per_leaf: i16,
    /// Length of each DKG round, seconds.
    pub dkg_round_secs: i32,
    /// Verification window, seconds.
    pub verification_window_secs: i32,
    /// Tally attestation window, seconds.
    pub attestation_window_secs: i32,
    /// Decryption window, seconds.
    pub decryption_window_secs: i32,
    /// Result attestation window, seconds.
    pub result_window_secs: i32,
    /// `interface_or_token` or `token_only`.
    pub registration_mode: String,
    /// Whether the result includes the invalid-ballot count.
    pub report_invalid: bool,
    /// Days after Finished before the identity mapping is erased.
    pub mapping_retention_days: i32,
    /// `none` or `evm`.
    pub target: String,
}

/// An election with its current attempt.
#[derive(Clone, Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct Election {
    /// UUID v7.
    #[schema(value_type = String)]
    pub election_id: Uuid,
    /// The organization's UUID v7.
    #[schema(value_type = String)]
    pub organization_id: Uuid,
    /// The Interface's external ID of the election.
    pub external_id: String,
    /// The current attempt's UUID v7.
    #[schema(value_type = String)]
    pub attempt_id: Uuid,
    /// The current attempt's number; 1 on create.
    pub attempt_no: i32,
    /// The current attempt's state; `ready` on create.
    pub state: String,
    /// While the current attempt is in `ready` past its start time, the number of configured
    /// authorities without a credential, which hold the scheduled start back ([EL-17]); absent
    /// otherwise, and once they have registered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_authorities: Option<i64>,
    /// The configuration.
    #[sqlx(flatten)]
    #[serde(flatten)]
    pub config: Config,
}

/// The IDs of a created election.
#[derive(Debug, Serialize, ToSchema)]
pub struct Created {
    /// UUID v7.
    #[schema(value_type = String)]
    pub election_id: Uuid,
    /// The attempt 1's UUID v7.
    #[schema(value_type = String)]
    pub attempt_id: Uuid,
}

/// The problems of one request, so a 422 lists them all.
#[derive(Debug, Default)]
pub struct Problems(Vec<String>);

impl Problems {
    /// Records that `field` is refused for `why`. Never pass a value of the request as `why`.
    pub fn add(&mut self, field: impl Display, why: impl Display) {
        self.0.push(format!("{field}: {why}"));
    }

    /// `Ok` if nothing was recorded, else the 422 `validation_failed`.
    pub fn finish(self) -> Result<(), ApiError> {
        if self.0.is_empty() {
            return Ok(());
        }
        Err(ApiError::Unprocessable {
            code: "validation_failed",
            message: self.0.join("; "),
        })
    }
}

/// An external ID ([DF-18]), or an empty string after recording the problem.
pub fn external_id(p: &mut Problems, field: impl Display, given: Option<&str>) -> String {
    match given {
        None => p.add(field, "required"),
        Some(s) => match ExternalId::try_from(s.to_owned()) {
            Ok(id) => return id.into(),
            Err(_) => p.add(field, "must be 1 to 128 printable ASCII characters"),
        },
    }
    String::new()
}

fn pick<T: Default>(p: &mut Problems, field: &str, given: Option<T>, fallback: Option<T>) -> T {
    given.or(fallback).unwrap_or_else(|| {
        p.add(field, "required");
        T::default()
    })
}

fn int<T: TryFrom<i64> + Default>(
    p: &mut Problems,
    field: &str,
    given: Option<i64>,
    fallback: Option<i64>,
    min: i64,
) -> T {
    match given.or(fallback) {
        None => p.add(field, "required"),
        Some(v) if v < min => p.add(field, format!("must be at least {min}")),
        Some(v) => match T::try_from(v) {
            Ok(t) => return t,
            Err(_) => p.add(field, "out of range"),
        },
    }
    T::default()
}

fn choice(
    p: &mut Problems,
    field: &str,
    given: Option<&str>,
    fallback: Option<&str>,
    allowed: &[&str],
) -> String {
    match given.or(fallback) {
        None => p.add(field, "required"),
        Some(v) if allowed.contains(&v) => return v.to_owned(),
        Some(_) => p.add(field, format!("must be one of {}", allowed.join(", "))),
    }
    String::new()
}

fn timestamp(
    p: &mut Problems,
    field: &str,
    given: Option<i64>,
    fallback: Option<i64>,
) -> Option<i64> {
    match given.or(fallback) {
        None => p.add(field, "required"),
        Some(v) if (0..=MAX_TIMESTAMP).contains(&v) => return Some(v),
        Some(_) => p.add(field, "out of range"),
    }
    None
}

impl Config {
    /// The configuration `body` asks for on top of `base` (the stored one on an edit), with the
    /// defaults of [`defaults`] on a create. A problem is recorded in `p` and the field takes a
    /// placeholder, so the result is only valid once `p` is empty.
    pub fn resolve(body: &ElectionBody, base: Option<&Config>, p: &mut Problems) -> Config {
        use defaults as d;
        let b = base;
        let ballot_type = pick(
            p,
            "ballot_type",
            body.ballot_type.clone(),
            b.map(|c| c.ballot_type.clone()),
        );
        let ballot_params = if ballot_type == SINGLE_CHOICE {
            match body
                .ballot_params
                .clone()
                .or(b.map(|c| c.ballot_params.clone()))
            {
                None => {
                    p.add("ballot_params", "required");
                    Value::Null
                }
                Some(v) => match serde_json::from_value::<SingleChoice>(v) {
                    Ok(params) => serde_json::to_value(params).unwrap_or_default(),
                    Err(_) => {
                        p.add("ballot_params", "not valid parameters of single_choice/v1");
                        Value::Null
                    }
                },
            }
        } else {
            // Refused by `check_staging`; the parameters of an unknown type are not read.
            Value::Null
        };

        let start = timestamp(p, "start_at", body.start_at, b.map(|c| c.start_at));
        let end = timestamp(p, "end_at", body.end_at, b.map(|c| c.end_at));
        if let (Some(s), Some(e)) = (start, end)
            && s >= e
        {
            p.add("start_at", "must be before end_at");
        }

        let mut verifier_set = Vec::new();
        match body.verifier_set.as_ref().or(b.map(|c| &c.verifier_set)) {
            None => p.add("verifier_set", "required"),
            Some(list) if list.len() > guards::MAX_VERIFIERS => p.add(
                "verifier_set",
                format!("must hold at most {} addresses", guards::MAX_VERIFIERS),
            ),
            Some(list) => {
                for (i, s) in list.iter().enumerate() {
                    match Address::from_strict_hex(s) {
                        Ok(a) => verifier_set.push(format!("{a:#x}")),
                        Err(_) => p.add(
                            format!("verifier_set[{i}]"),
                            "must be an address in 0x and lowercase hex, or EIP-55",
                        ),
                    }
                }
            }
        }

        let dur = |p: &mut Problems, field: &str, given, base: Option<i32>, default| {
            int(p, field, given, base.map(i64::from).or(Some(default)), 1)
        };
        Config {
            name: {
                let name = pick(p, "name", body.name.clone(), b.map(|c| c.name.clone()));
                if name.is_empty() || name.len() > 256 {
                    p.add("name", "must be 1 to 256 bytes");
                }
                name
            },
            ballot_type,
            ballot_params,
            start_at: start.unwrap_or_default(),
            end_at: end.unwrap_or_default(),
            threshold: int(
                p,
                "threshold",
                body.threshold,
                b.map(|c| c.threshold.into()),
                2,
            ),
            revote_policy: choice(
                p,
                "revote_policy",
                body.revote_policy.as_deref(),
                b.map(|c| c.revote_policy.as_str()),
                &["single", "last_counts"],
            ),
            storage_strategy: choice(
                p,
                "storage_strategy",
                body.storage_strategy.as_deref(),
                b.map(|c| c.storage_strategy.as_str()),
                &["calldata", "storage", "offchain"],
            ),
            verifier_set,
            attestations_required: int(
                p,
                "attestations_required",
                body.attestations_required,
                b.map(|c| c.attestations_required.into()),
                1,
            ),
            min_counted: int(
                p,
                "min_counted",
                body.min_counted,
                b.map(|c| i64::from(c.min_counted)).or(Some(d::MIN_COUNTED)),
                1,
            ),
            max_ballots_per_leaf: int(
                p,
                "max_ballots_per_leaf",
                body.max_ballots_per_leaf,
                b.map(|c| i64::from(c.max_ballots_per_leaf))
                    .or(Some(d::MAX_BALLOTS_PER_LEAF)),
                1,
            ),
            dkg_round_secs: dur(
                p,
                "dkg_round_secs",
                body.dkg_round_secs,
                b.map(|c| c.dkg_round_secs),
                d::DKG_ROUND_SECS,
            ),
            verification_window_secs: dur(
                p,
                "verification_window_secs",
                body.verification_window_secs,
                b.map(|c| c.verification_window_secs),
                d::VERIFICATION_WINDOW_SECS,
            ),
            attestation_window_secs: dur(
                p,
                "attestation_window_secs",
                body.attestation_window_secs,
                b.map(|c| c.attestation_window_secs),
                d::ATTESTATION_WINDOW_SECS,
            ),
            decryption_window_secs: dur(
                p,
                "decryption_window_secs",
                body.decryption_window_secs,
                b.map(|c| c.decryption_window_secs),
                d::DECRYPTION_WINDOW_SECS,
            ),
            result_window_secs: dur(
                p,
                "result_window_secs",
                body.result_window_secs,
                b.map(|c| c.result_window_secs),
                d::RESULT_WINDOW_SECS,
            ),
            registration_mode: choice(
                p,
                "registration_mode",
                body.registration_mode.as_deref(),
                Some(b.map_or(d::REGISTRATION_MODE, |c| c.registration_mode.as_str())),
                &["interface_or_token", "token_only"],
            ),
            report_invalid: body
                .report_invalid
                .or(b.map(|c| c.report_invalid))
                .unwrap_or(d::REPORT_INVALID),
            mapping_retention_days: int(
                p,
                "mapping_retention_days",
                body.mapping_retention_days,
                b.map(|c| i64::from(c.mapping_retention_days))
                    .or(Some(d::MAPPING_RETENTION_DAYS)),
                0,
            ),
            target: choice(
                p,
                "target",
                body.target.as_deref(),
                b.map(|c| c.target.as_str()),
                &["none", "evm"],
            ),
        }
    }

    /// Refuses what Core-API does not support yet (D-07 of #36): a 422 whose code names the
    /// issue that lifts the first refusal and whose message lists them all.
    pub fn check_staging(&self) -> Result<(), ApiError> {
        let refusals = [
            (
                self.ballot_type != SINGLE_CHOICE,
                "ballot_type_pending_58",
                "ballot_type: only single_choice/v1 is supported until #58",
            ),
            (
                self.revote_policy == "last_counts",
                "revote_policy_pending_61",
                "revote_policy: last_counts is not supported until #61",
            ),
            (
                self.registration_mode == "token_only",
                "registration_mode_pending_59",
                "registration_mode: token_only is not supported until #59",
            ),
            (
                self.storage_strategy == "offchain",
                "storage_strategy_pending_56",
                "storage_strategy: offchain is not supported until #56",
            ),
            (
                self.target == "evm",
                "target_pending_52",
                "target: evm is not supported until #52",
            ),
        ];
        let hit: Vec<_> = refusals.iter().filter(|r| r.0).collect();
        match hit.first() {
            None => Ok(()),
            Some(first) => Err(ApiError::Unprocessable {
                code: first.1,
                message: hit.iter().map(|r| r.2).collect::<Vec<_>>().join("; "),
            }),
        }
    }
}

/// The query of an [`Election`] with the `tail` appended: a macro, because sqlx takes only
/// literal SQL.
macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT e.id AS election_id, e.organization_id, e.external_id,
        a.id AS attempt_id, a.attempt_no, a.state::text AS state,
        CASE WHEN a.state = 'ready' AND e.start_at <= now() THEN NULLIF((
            SELECT count(*) FROM participant p
            WHERE p.election_id = e.id AND p.role = 'authority' AND p.credential IS NULL
        ), 0) END AS missing_authorities,
        e.name, e.ballot_type, e.ballot_params,
        EXTRACT(EPOCH FROM e.start_at)::bigint AS start_at,
        EXTRACT(EPOCH FROM e.end_at)::bigint AS end_at,
        e.threshold, e.revote_policy::text AS revote_policy,
        e.storage_strategy::text AS storage_strategy, e.verifier_set,
        e.attestations_required, e.min_counted, e.max_ballots_per_leaf, e.dkg_round_secs,
        e.verification_window_secs, e.attestation_window_secs, e.decryption_window_secs,
        e.result_window_secs, e.registration_mode::text AS registration_mode,
        e.report_invalid, e.mapping_retention_days, e.target::text AS target
    FROM election e JOIN election_attempt a ON a.id = e.current_attempt_id ",
            $tail
        )
    };
}

// $1..$3 are the election's ID, organization and external ID; $4.. the configuration, in the
// order of `bind_config`.
const INSERT: &str = "INSERT INTO election (
        id, organization_id, external_id, name, ballot_type, ballot_params, start_at, end_at,
        threshold, revote_policy, storage_strategy, verifier_set, attestations_required,
        min_counted, max_ballots_per_leaf, dkg_round_secs, verification_window_secs,
        attestation_window_secs, decryption_window_secs, result_window_secs, registration_mode,
        report_invalid, mapping_retention_days, target)
    VALUES (
        $1, $2, $3, $4, $5, $6, to_timestamp($7::bigint::float8), to_timestamp($8::bigint::float8),
        $9, $10::text::revote_policy, $11::text::storage_strategy, $12, $13, $14, $15, $16, $17,
        $18, $19, $20, $21::text::registration_mode, $22, $23, $24::text::deployment_target)";

const UPDATE: &str = "UPDATE election SET
        name = $4, ballot_type = $5, ballot_params = $6,
        start_at = to_timestamp($7::bigint::float8), end_at = to_timestamp($8::bigint::float8),
        threshold = $9, revote_policy = $10::text::revote_policy,
        storage_strategy = $11::text::storage_strategy, verifier_set = $12,
        attestations_required = $13, min_counted = $14, max_ballots_per_leaf = $15,
        dkg_round_secs = $16, verification_window_secs = $17, attestation_window_secs = $18,
        decryption_window_secs = $19, result_window_secs = $20,
        registration_mode = $21::text::registration_mode, report_invalid = $22,
        mapping_retention_days = $23, target = $24::text::deployment_target, updated_at = now()
    WHERE id = $1 AND organization_id = $2 AND external_id = $3";

type Query<'q> = sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>;

fn bind_config<'q>(q: Query<'q>, c: &'q Config) -> Query<'q> {
    q.bind(&c.name)
        .bind(&c.ballot_type)
        .bind(&c.ballot_params)
        .bind(c.start_at)
        .bind(c.end_at)
        .bind(c.threshold)
        .bind(&c.revote_policy)
        .bind(&c.storage_strategy)
        .bind(sqlx::types::Json(&c.verifier_set))
        .bind(c.attestations_required)
        .bind(c.min_counted)
        .bind(c.max_ballots_per_leaf)
        .bind(c.dkg_round_secs)
        .bind(c.verification_window_secs)
        .bind(c.attestation_window_secs)
        .bind(c.decryption_window_secs)
        .bind(c.result_window_secs)
        .bind(&c.registration_mode)
        .bind(c.report_invalid)
        .bind(c.mapping_retention_days)
        .bind(&c.target)
}

/// The kind of a database error, if it is one.
pub fn db_kind(e: &sqlx::Error) -> Option<ErrorKind> {
    e.as_database_error().map(|d| d.kind())
}

/// Creates the organization with this external ID, or returns the existing one's ID.
pub async fn create_organization(db: &PgPool, given: Option<&str>) -> Result<Uuid, ApiError> {
    let mut p = Problems::default();
    let external = external_id(&mut p, "external_id", given);
    p.finish()?;
    sqlx::query_scalar(
        "INSERT INTO organization (id, external_id) VALUES ($1, $2)
         ON CONFLICT (external_id) DO UPDATE SET external_id = organization.external_id
         RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(external)
    .fetch_one(db)
    .await
    .map_err(ApiError::internal)
}

/// Creates the election and its attempt 1 in `ready` in one transaction, once the configuration
/// passes the [`guards`] under `ctx` ([SM-01], [TD-02], [SM-19], [TD-03], [SM-16], [SM-38]).
pub async fn create(
    db: &PgPool,
    body: &ElectionBody,
    ctx: &GuardContext,
) -> Result<Created, ApiError> {
    let mut p = Problems::default();
    let organization = match body.organization_id.as_deref().map(Uuid7::from_str) {
        Some(Ok(id)) => Uuid::from(id),
        Some(Err(_)) => {
            p.add("organization_id", "must be a UUID v7, hyphenated lowercase");
            Uuid::nil()
        }
        None => {
            p.add("organization_id", "required");
            Uuid::nil()
        }
    };
    let external = external_id(&mut p, "external_id", body.external_id.as_deref());
    let config = Config::resolve(body, None, &mut p);
    p.finish()?;
    config.check_staging()?;
    guards::enforce(&config, ctx)?;

    let (election_id, attempt_id) = (Uuid::now_v7(), Uuid::now_v7());
    let mut tx = db.begin().await.map_err(ApiError::internal)?;
    let inserted = bind_config(
        sqlx::query(INSERT)
            .bind(election_id)
            .bind(organization)
            .bind(&external),
        &config,
    )
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {}
        Err(e) => {
            return Err(match db_kind(&e) {
                Some(ErrorKind::UniqueViolation) => {
                    ApiError::Conflict("the organization already has this election".into())
                }
                Some(ErrorKind::ForeignKeyViolation) => {
                    ApiError::NotFound("no such organization".into())
                }
                _ => ApiError::internal(e),
            });
        }
    }
    sqlx::query(
        "INSERT INTO election_attempt (id, election_id, attempt_no, state)
         VALUES ($1, $2, 1, 'ready')",
    )
    .bind(attempt_id)
    .bind(election_id)
    .execute(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    sqlx::query("UPDATE election SET current_attempt_id = $2 WHERE id = $1")
        .bind(election_id)
        .bind(attempt_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(Created {
        election_id,
        attempt_id,
    })
}

/// The election and its current attempt.
pub async fn get(db: &PgPool, id: Uuid) -> Result<Election, ApiError> {
    sqlx::query_as(select!("WHERE e.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::NotFound("no such election".into()))
}

/// Applies `body` to the election while its current attempt is `ready` (409 otherwise), once the
/// merged configuration passes the [`guards`] under `ctx`; a refused edit changes nothing. The
/// row stays locked until the commit, so the attempt cannot leave `ready` in between.
pub async fn edit(
    db: &PgPool,
    id: Uuid,
    body: &ElectionBody,
    ctx: &GuardContext,
) -> Result<Election, ApiError> {
    if body.organization_id.is_some() || body.external_id.is_some() {
        let mut p = Problems::default();
        for (field, given) in [
            ("organization_id", &body.organization_id),
            ("external_id", &body.external_id),
        ] {
            if given.is_some() {
                p.add(field, "cannot be changed");
            }
        }
        p.finish()?;
    }
    let mut tx = db.begin().await.map_err(ApiError::internal)?;
    let current: Election = sqlx::query_as(select!("WHERE e.id = $1 FOR UPDATE OF e, a"))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::NotFound("no such election".into()))?;
    if current.state != "ready" {
        return Err(ApiError::Conflict(
            "the election's current attempt is not in ready".into(),
        ));
    }
    let mut p = Problems::default();
    let config = Config::resolve(body, Some(&current.config), &mut p);
    p.finish()?;
    config.check_staging()?;
    guards::enforce(&config, ctx)?;
    bind_config(
        sqlx::query(UPDATE)
            .bind(id)
            .bind(current.organization_id)
            .bind(&current.external_id),
        &config,
    )
    .execute(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(Election { config, ..current })
}

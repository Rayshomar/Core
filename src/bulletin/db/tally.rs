//! The tally, attestation and partial mirrors projected from signed board entries.

use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use protocol::board::{
    Attestation, AttestationSubject, BoardEntry, CipherTally, PartialDecryption,
    PartialVerification, Transition, TransitionAction,
};
use protocol::encoding::{BlobRef, Party};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{BoardError, BoardResult, internal, mirror_id};

#[cfg(test)]
mod tests;

fn blob_ref(data: &BlobRef) -> Value {
    json!({"strategy": data.strategy, "hash": data.hash, "size": data.size, "uri": data.uri})
}

/// The fixed-size metadata stored on the signed entry after checking its commitments
/// ([TD-05], [DF-05]). The signed payload remains the source for independent verification.
pub(super) struct Guard {
    pub(super) count: u32,
    pub(super) hash: B256,
}

impl Guard {
    pub(super) fn validate_payload(bytes: &[u8]) -> BoardResult<Self> {
        let (tally, count) = CipherTally::decode_logged(bytes).map_err(internal)?;
        let count = count.ok_or(BoardError::InvalidPayload(
            "invalid counted list or cipher tally commitment",
        ))?;
        Ok(Self {
            count,
            hash: tally.cipherTally.hash,
        })
    }

    pub(super) fn encode(&self) -> [u8; 36] {
        let mut bytes = [0; 36];
        bytes[..4].copy_from_slice(&self.count.to_be_bytes());
        bytes[4..].copy_from_slice(self.hash.as_slice());
        bytes
    }

    pub(super) fn decode(bytes: &[u8]) -> BoardResult<Option<Self>> {
        if bytes.is_empty() {
            return Ok(None);
        }
        let (count, hash) = bytes
            .split_first_chunk::<4>()
            .ok_or_else(|| internal("short tally guard metadata"))?;
        Ok(Some(Self {
            count: u32::from_be_bytes(*count),
            hash: B256::try_from(hash).map_err(internal)?,
        }))
    }
}

/// The party list uses one-based indices, including Core-API at the end.
pub(super) fn party_index(parties: &[Party], leaf: B256) -> BoardResult<i16> {
    let index = if leaf.is_zero() {
        parties
            .last()
            .filter(|p| p.leaf.is_zero())
            .map(|_| parties.len())
    } else {
        parties.iter().position(|p| p.leaf == leaf).map(|i| i + 1)
    }
    .ok_or_else(|| internal("partial's party missing from the configuration"))?;
    i16::try_from(index).map_err(internal)
}

pub(super) async fn mirror_tally(
    conn: &mut PgConnection,
    attempt: Uuid,
    entry: &BoardEntry,
) -> BoardResult<()> {
    let (tally, checked_count) = CipherTally::decode_logged(&entry.payload).map_err(internal)?;
    sqlx::query(
        "INSERT INTO tally (attempt_id, counted_list_hash, counted_count, cipher_tally_hash,
                            cipher_tally_ref, computed_at)
         VALUES ($1, $2, $3, $4, $5, to_timestamp($6))",
    )
    .bind(attempt)
    .bind(tally.countedListHash.as_slice())
    .bind(i32::try_from(checked_count.unwrap_or_default()).map_err(internal)?)
    .bind(tally.cipherTally.hash.as_slice())
    .bind(blob_ref(&tally.cipherTally))
    .bind(i64::try_from(entry.timestamp).map_err(internal)?)
    .execute(conn)
    .await
    .map_err(internal)?;
    Ok(())
}

pub(super) async fn mirror_attestation(
    conn: &mut PgConnection,
    attempt: Uuid,
    entry: &BoardEntry,
) -> BoardResult<()> {
    let attestation = Attestation::abi_decode(&entry.payload).map_err(internal)?;
    let subject = match AttestationSubject::try_from(attestation.subject).map_err(internal)? {
        AttestationSubject::Tally => "tally",
        AttestationSubject::Result => "result",
    };
    sqlx::query(
        "INSERT INTO tally_attestation (attempt_id, verifier, subject, attested_hash,
                                        tx_hash, block_number, created_at)
         VALUES ($1, $2, $3::text::attestation_subject, $4, $5, $6, to_timestamp($7))",
    )
    .bind(attempt)
    .bind(attestation.verifier.as_slice())
    .bind(subject)
    .bind(attestation.attestedHash.as_slice())
    .bind(entry.entry_hash.as_slice())
    .bind(i64::try_from(entry.seq).map_err(internal)?)
    .bind(i64::try_from(entry.timestamp).map_err(internal)?)
    .execute(conn)
    .await
    .map_err(internal)?;
    Ok(())
}

pub(super) async fn mirror_partial(
    conn: &mut PgConnection,
    attempt: Uuid,
    entry: &BoardEntry,
    parties: &[Party],
) -> BoardResult<()> {
    let partial = PartialDecryption::abi_decode(&entry.payload).map_err(internal)?;
    sqlx::query(
        "INSERT INTO partial_decryption (id, attempt_id, party_index, share_hash, share_ref,
                                         status, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, 'posted', to_timestamp($6), to_timestamp($6))",
    )
    .bind(mirror_id(entry)?)
    .bind(attempt)
    .bind(party_index(parties, partial.leaf)?)
    .bind(partial.data.hash.as_slice())
    .bind(blob_ref(&partial.data))
    .bind(i64::try_from(entry.timestamp).map_err(internal)?)
    .execute(conn)
    .await
    .map_err(internal)?;
    Ok(())
}

pub(super) async fn mirror_partial_verification(
    conn: &mut PgConnection,
    attempt: Uuid,
    entry: &BoardEntry,
    parties: &[Party],
) -> BoardResult<()> {
    let transition = Transition::abi_decode(&entry.payload).map_err(internal)?;
    if transition.action != u8::from(TransitionAction::PartialVerification) {
        return Ok(());
    }
    let finding = PartialVerification::abi_decode(&transition.data).map_err(internal)?;
    let status = if finding.valid { "valid" } else { "invalid" };
    let result = sqlx::query(
        "UPDATE partial_decryption SET status = $3::text::partial_status, updated_at = to_timestamp($4)
         WHERE attempt_id = $1 AND party_index = $2",
    )
    .bind(attempt)
    .bind(party_index(parties, finding.leaf)?)
    .bind(status)
    .bind(i64::try_from(entry.timestamp).map_err(internal)?)
    .execute(conn)
    .await
    .map_err(internal)?;
    if result.rows_affected() != 1 {
        return Err(internal("partial mirror row missing"));
    }
    Ok(())
}

/// Projects a canonical v1 result from its signed bytes [DF-27]. Result admission and terminal
/// state depend on the attested board entry even when a result has no supported local decoding.
pub(super) async fn mirror_result(
    conn: &mut PgConnection,
    attempt: Uuid,
    entry: &BoardEntry,
    config: &protocol::encoding::ElectionConfig,
    counted: u32,
) -> BoardResult<()> {
    use protocol::ballot::Params;
    use protocol::board::ElectionResult;
    use protocol::finishing::decode_single_choice_result;

    if config.reportInvalid {
        return Ok(());
    }
    let frozen: Option<Value> = sqlx::query_scalar(
        "SELECT e.ballot_params FROM election_attempt a JOIN election e ON e.id = a.election_id
         WHERE a.id = $1 AND e.target = 'none'",
    )
    .bind(attempt)
    .fetch_optional(&mut *conn)
    .await
    .map_err(internal)?;
    let Some(Ok(Params::SingleChoice(params))) =
        frozen.map(|params| crate::dkg::frozen_ballot_params(config, params))
    else {
        return Ok(());
    };
    let posted = ElectionResult::abi_decode(&entry.payload).map_err(internal)?;
    let Ok(result) = decode_single_choice_result(&posted.result, &params, u64::from(counted))
    else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO result (attempt_id, result, result_hash, created_at)
         VALUES ($1, $2, $3, to_timestamp($4))",
    )
    .bind(attempt)
    .bind(sqlx::types::Json(result))
    .bind(posted.resultHash.as_slice())
    .bind(i64::try_from(entry.timestamp).map_err(internal)?)
    .execute(conn)
    .await
    .map_err(internal)?;
    Ok(())
}

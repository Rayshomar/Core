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

use super::{BoardResult, internal, mirror_id};

#[cfg(test)]
mod tests;

fn blob_ref(data: &BlobRef) -> Value {
    json!({"strategy": data.strategy, "hash": data.hash, "size": data.size, "uri": data.uri})
}

/// The party list uses one-based indices, including Core-API at the end.
fn party_index(parties: &[Party], leaf: B256) -> BoardResult<i16> {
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

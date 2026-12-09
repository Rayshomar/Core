//! Check the final publication, durably store Core's share, then open the no-chain board.

use std::{cell::RefCell, sync::Arc};

use alloy_primitives::{B256, Bytes, keccak256};
use alloy_sol_types::SolValue;
use dkg::{ArtifactRef, Finalized, State};
use protocol::board::{BoardEntry, Configuration, PublishedKeys, Transition, TransitionAction};
use protocol::encoding::{BlobRef, BoardEntryKind, ElectionConfig};
use protocol::fhe::{self, ElectionContext, ObjectKind, TfheParams};
use protocol::ids::AttemptId;
use protocol::sealed_secret::{Kind, SealedSecret};
use sqlx::PgConnection;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::artifacts::{self, invalid};
use super::rounds::{Session, Step};
use super::{Coordinator, TFHE_VERSION};
use crate::bulletin::{BulletinBoard, DbBoard};
use crate::elections::transitions::{self, Actor, AttemptState};
use crate::error::ApiError;
use crate::registry::freeze::blob;

const VK_LIMIT: u64 = dkg::MAX_BACKEND_PAYLOAD_BYTES as u64;

struct PublicKey<'a> {
    kind: &'static str,
    party: Option<i16>,
    reference: &'a BlobRef,
    limit: u64,
}

impl Coordinator {
    /// Each successful step commits before the next one starts. Publication leaves the snapshot
    /// available for retry. The durable share binds the publication and replaces the snapshot
    /// before the board can open ([KG-13], [DF-05], [DF-06], [DF-23], [SM-06]).
    pub(super) async fn finish(
        &self,
        tx: &mut PgConnection,
        board: &DbBoard,
        session: &Session,
        config: &ElectionConfig,
        log: &[BoardEntry],
        head: B256,
    ) -> Result<Step, ApiError> {
        let binding = &session.binding;
        let attempt = Uuid::from(binding.attempt);
        let published = publication(log)?.0;
        if let Some(share) = self.secrets.read_share(tx, binding).await? {
            let keys =
                published.ok_or_else(|| invalid("a durable DKG share requires published keys"))?;
            let commitment = keccak256(keys.abi_encode());
            let envelope = share
                .get(64..)
                .filter(|_| share.starts_with(commitment.as_slice()))
                .ok_or_else(|| invalid("the publication does not match the durable share"))?;
            let sealed = SealedSecret::from_bytes(envelope).map_err(ApiError::internal)?;
            if sealed.header.kind != Kind::DecryptionShare {
                return Err(invalid("the durable envelope is not a DKG share"));
            }
            for key in key_entries(&keys, session)? {
                self.published_bytes(tx, attempt, &key).await?;
            }
            if !board.lock_dkg_head(tx, head).await? {
                return Ok(Step::Continue);
            }
            board.unlock_dkg(tx).await?;
            let updated = sqlx::query(
                "UPDATE dkg_session SET status = 'completed', updated_at = now()
                 WHERE attempt_id = $1 AND status = 'open' AND transcript_hash = $2",
            )
            .bind(attempt)
            .bind(keys.transcriptHash.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
            if updated.rows_affected() != 1 {
                return Err(invalid(
                    "the open session has no matching finalized transcript",
                ));
            }
            transitions::record(
                tx,
                attempt,
                AttemptState::Starting,
                AttemptState::InProgress,
                Actor::Core,
                Some("unlock"),
                None,
            )
            .await?;
            return Ok(Step::Changed);
        }

        let snapshot = self
            .secrets
            .read_snapshot(tx, binding)
            .await?
            .ok_or_else(|| invalid("the finalized DKG snapshot is missing"))?;
        let state: State = serde_json::from_slice(&snapshot).map_err(ApiError::internal)?;
        if state.party() != binding.party
            || state.params().session_id != binding.session
            || state.params().config_hash != session.params.config_hash
            || state.params().crs_max_bits != session.params.crs_max_bits
            || state.current_round().is_some()
        {
            return Err(invalid(
                "the finalized snapshot does not match the signed DKG session",
            ));
        }
        let (finalized, passphrase, fetched) = self.finalize(state).await?;
        let Some(keys) = published else {
            let keys = self
                .prepare_publication(session, &finalized, fetched)
                .await?;
            if !board.lock_dkg_head(tx, head).await? {
                return Ok(Step::Continue);
            }
            for (key, bytes) in key_entries(&keys, session)?
                .iter()
                .zip(output_bytes(&finalized))
            {
                mirror(
                    tx,
                    attempt,
                    key,
                    (key.reference.strategy != 3).then_some(bytes),
                )
                .await?;
            }
            board.publish_dkg_keys(tx, &keys).await?;
            return Ok(Step::Continue);
        };

        if keys.transcriptHash != finalized.transcript_hash
            || keys.vks.len() != finalized.public.verification_keys.len()
        {
            return Err(invalid(
                "the published transcript does not match Core's finalized outputs",
            ));
        }
        let bytes = self
            .checked_publication(tx, attempt, &keys, session, &finalized, fetched)
            .await?;
        let context = context(board, config, &keys)?;
        let shape = session.shape.clone();
        let hashes = [keys.ek.hash, keys.evk.hash, keys.crs.hash];
        let finalized = tokio::task::spawn_blocking(move || {
            dkg::check_public_outputs(&finalized.public, hashes).map_err(ApiError::internal)?;
            fhe::read_ek(&context, &bytes[0]).map_err(ApiError::internal)?;
            fhe::read_evk(&context, &bytes[1]).map_err(ApiError::internal)?;
            fhe::read_crs(&context, &shape, &bytes[2]).map_err(ApiError::internal)?;
            Ok::<_, ApiError>(finalized)
        })
        .await
        .map_err(ApiError::internal)??;

        if !board.lock_dkg_head(tx, head).await? {
            return Ok(Step::Continue);
        }
        for (key, bytes) in key_entries(&keys, session)?
            .iter()
            .zip(output_bytes(&finalized))
        {
            mirror(
                tx,
                attempt,
                key,
                (key.reference.strategy != 3).then_some(bytes),
            )
            .await?;
        }
        sqlx::query(
            "UPDATE dkg_session SET transcript_hash = $2, backend_data = $3, updated_at = now()
             WHERE attempt_id = $1 AND status = 'open'",
        )
        .bind(attempt)
        .bind(keys.transcriptHash.as_slice())
        .bind(&finalized.public.backend_data)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;

        // Custody wraps these bytes together. The passphrase lives only in this backup-excluded
        // envelope and memory. The publication digest authenticates interrupted unlocks.
        let mut share = Zeroizing::new(keccak256(keys.abi_encode()).to_vec());
        share.extend_from_slice(passphrase.as_slice());
        share.extend_from_slice(&finalized.sealed_dsk.to_bytes());
        self.secrets.save_final_share(tx, binding, &share).await?;
        Ok(Step::Continue)
    }

    async fn finalize(
        &self,
        state: State,
    ) -> Result<(Finalized, Zeroizing<[u8; 32]>, Option<BlobRef>), ApiError> {
        let backend = self.backend.clone();
        let store = self.artifacts.clone();
        let handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let mut passphrase = Zeroizing::new([0; 32]);
            getrandom::fill(passphrase.as_mut()).map_err(ApiError::internal)?;
            let fetched = RefCell::new(None);
            let result = backend
                .finalize(state, passphrase.as_slice(), &|reference: &ArtifactRef| {
                    let reference = BlobRef {
                        hash: reference.hash,
                        size: reference.size,
                        uri: reference.uri.clone(),
                        strategy: 3,
                    };
                    let bytes = handle
                        .block_on(artifacts::fetch(
                            &*store,
                            &reference,
                            ObjectKind::Evk.size_limit(),
                        ))
                        .map_err(|_| dkg::Error::Artifact)?;
                    fetched.replace(Some(reference));
                    Ok(Arc::from(bytes.as_ref()))
                })
                .map_err(ApiError::internal)?;
            Ok((result, passphrase, fetched.into_inner()))
        })
        .await
        .map_err(ApiError::internal)?
    }

    async fn prepare_publication(
        &self,
        session: &Session,
        finalized: &Finalized,
        evk: Option<BlobRef>,
    ) -> Result<PublishedKeys, ApiError> {
        let evk = evk.ok_or_else(|| invalid("finalization did not provide an EvK reference"))?;
        let strategy = session.storage_strategy;
        let ek = self.place(strategy, finalized.public.ek.clone()).await?;
        let crs = self.place(strategy, finalized.public.crs.clone()).await?;
        let mut vks = Vec::new();
        for vk in &finalized.public.verification_keys {
            vks.push(self.place(strategy, Arc::from(vk.as_slice())).await?);
        }
        let keys = PublishedKeys {
            ek,
            evk,
            crs,
            vks,
            transcriptHash: finalized.transcript_hash,
        };
        key_entries(&keys, session)?;
        Ok(keys)
    }

    async fn place(&self, strategy: u8, bytes: Arc<[u8]>) -> Result<BlobRef, ApiError> {
        let mut reference = tokio::task::spawn_blocking({
            let bytes = bytes.clone();
            move || blob(strategy, &bytes)
        })
        .await
        .map_err(ApiError::internal)?;
        if strategy == 3 {
            reference.uri = artifacts::upload(&*self.artifacts, bytes).await?;
        }
        Ok(reference)
    }

    async fn checked_publication(
        &self,
        tx: &mut PgConnection,
        attempt: Uuid,
        keys: &PublishedKeys,
        session: &Session,
        finalized: &Finalized,
        fetched: Option<BlobRef>,
    ) -> Result<Vec<Bytes>, ApiError> {
        let mut bytes = Vec::new();
        for (key, local) in key_entries(keys, session)?
            .iter()
            .zip(output_bytes(finalized))
        {
            // The finalized dealer fetch can serve the identical signed board reference.
            let available = if key.kind == "evk" && fetched.as_ref() == Some(key.reference) {
                axum::body::Bytes::from_owner(finalized.public.evk.clone()).into()
            } else if key.kind == "vk" && key.reference.strategy != 3 {
                // Inline VKs are reproducible from the signed transcript.
                if !key.reference.matches(local) {
                    return Err(invalid(
                        "the published VK does not match Core's finalized output",
                    ));
                }
                Bytes::copy_from_slice(local)
            } else {
                self.published_bytes(tx, attempt, key).await?
            };
            if available.len() != local.len() || (key.kind == "vk" && available.as_ref() != local) {
                return Err(invalid(
                    "published key bytes do not match Core's finalized output",
                ));
            }
            bytes.push(available);
        }
        Ok(bytes)
    }

    async fn published_bytes(
        &self,
        tx: &mut PgConnection,
        attempt: Uuid,
        key: &PublicKey<'_>,
    ) -> Result<Bytes, ApiError> {
        let reference = key.reference;
        if reference.strategy == 3 {
            return artifacts::fetch(&*self.artifacts, reference, key.limit).await;
        }
        let bytes: Vec<u8> = sqlx::query_scalar(
            "SELECT data FROM key_material
             WHERE attempt_id = $1 AND kind = $2::key_kind AND party_index IS NOT DISTINCT FROM $3
               AND data IS NOT NULL AND octet_length(data) = $4",
        )
        .bind(attempt)
        .bind(key.kind)
        .bind(key.party)
        .bind(i64::try_from(reference.size).map_err(ApiError::internal)?)
        .fetch_optional(tx)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| invalid("inline DKG key bytes are unavailable"))?;
        if !reference.matches(&bytes) {
            return Err(invalid(
                "inline DKG key bytes do not match the signed reference",
            ));
        }
        Ok(bytes.into())
    }

    pub(super) async fn read_evaluation_key(
        &self,
        attempt: AttemptId,
    ) -> Result<Arc<tfhe::ServerKey>, ApiError> {
        let board = DbBoard::with_clock(
            self.db.clone(),
            self.signer.clone(),
            attempt,
            self.clock.clone(),
        );
        let log = board.log(0).await?;
        let (evk, context) = tokio::task::spawn_blocking({
            let signer = self.signer.address();
            let board = board.clone();
            move || {
                protocol::board::verify_log_for_board(&log, signer, board.address())
                    .map_err(|_| invalid("invalid signed key publication history"))?;
                let (keys, unlocked) = publication(&log)?;
                let keys = keys
                    .filter(|_| unlocked)
                    .ok_or_else(|| invalid("the board has no unlocked key publication"))?;
                let configuration = Configuration::abi_decode_validate(&log[0].payload)
                    .map_err(ApiError::internal)?;
                let context = context(&board, &configuration.config, &keys)?;
                Ok::<_, ApiError>((keys.evk, context))
            }
        })
        .await
        .map_err(ApiError::internal)??;
        let bytes = artifacts::fetch(&*self.artifacts, &evk, ObjectKind::Evk.size_limit()).await?;
        tokio::task::spawn_blocking(move || {
            fhe::read_evk(&context, &bytes)
                .map(Arc::new)
                .map_err(ApiError::internal)
        })
        .await
        .map_err(ApiError::internal)?
    }
}

fn output_bytes(finalized: &Finalized) -> impl Iterator<Item = &[u8]> {
    let output = &finalized.public;
    [&*output.ek, &*output.evk, &*output.crs]
        .into_iter()
        .chain(output.verification_keys.iter().map(Vec::as_slice))
}

fn key_entries<'a>(
    keys: &'a PublishedKeys,
    session: &Session,
) -> Result<Vec<PublicKey<'a>>, ApiError> {
    if keys.vks.len() != usize::from(session.binding.party) {
        return Err(invalid("the board must publish one VK per party in order"));
    }
    let mut entries = vec![
        PublicKey {
            kind: "ek",
            party: None,
            reference: &keys.ek,
            limit: ObjectKind::Ek.size_limit(),
        },
        PublicKey {
            kind: "evk",
            party: None,
            reference: &keys.evk,
            limit: ObjectKind::Evk.size_limit(),
        },
        PublicKey {
            kind: "crs",
            party: None,
            reference: &keys.crs,
            limit: ObjectKind::Crs.size_limit(),
        },
    ];
    for (index, reference) in keys.vks.iter().enumerate() {
        let party = i16::try_from(index + 1).map_err(ApiError::internal)?;
        entries.push(PublicKey {
            kind: "vk",
            party: Some(party),
            reference,
            limit: VK_LIMIT,
        });
    }
    for key in &entries {
        let reference = key.reference;
        let strategy = if key.kind == "evk" {
            3
        } else {
            session.storage_strategy
        };
        if reference.strategy != strategy
            || reference.size == 0
            || reference.size > key.limit
            || (strategy == 3 && artifacts::cid(&reference.uri).is_none())
            || (strategy != 3 && !reference.uri.is_empty())
        {
            return Err(invalid("invalid published DKG key reference"));
        }
    }
    Ok(entries)
}

fn publication(log: &[BoardEntry]) -> Result<(Option<PublishedKeys>, bool), ApiError> {
    let mut keys = None;
    let mut unlocked = false;
    for entry in log
        .iter()
        .filter(|entry| entry.kind == u8::from(BoardEntryKind::Transition))
    {
        let transition =
            Transition::abi_decode_validate(&entry.payload).map_err(ApiError::internal)?;
        match TransitionAction::try_from(transition.action) {
            Ok(TransitionAction::PublishKeys) => {
                if keys.is_some() {
                    return Err(invalid("the board has more than one key publication"));
                }
                keys = Some(
                    PublishedKeys::abi_decode_validate(&transition.data)
                        .map_err(ApiError::internal)?,
                );
            }
            Ok(TransitionAction::Unlock) if keys.is_some() => unlocked = true,
            _ => {}
        }
    }
    Ok((keys, unlocked))
}

fn context(
    board: &DbBoard,
    config: &ElectionConfig,
    keys: &PublishedKeys,
) -> Result<ElectionContext, ApiError> {
    if !config.tfheVersion.is_empty() && config.tfheVersion != TFHE_VERSION {
        return Err(invalid("the published TFHE version is unavailable"));
    }
    Ok(ElectionContext {
        chain_id: board.chain_id(),
        bbsc_address: board.address(),
        // The three key readers only use the TFHE parameter set and key commitments.
        attempt: 0,
        ballot_type: config.ballotTypeId.clone(),
        params_hash: config.ballotParams.hash,
        ek_hash: keys.ek.hash,
        evk_hash: keys.evk.hash,
        crs_hash: keys.crs.hash,
        tfhe_params: TfheParams::from_id(&config.tfheParams).map_err(ApiError::internal)?,
        revote_policy: config.revotePolicy,
        storage_strategy: config.storageStrategy,
        tally_width: config.tallyWidth,
    })
}

async fn mirror(
    tx: &mut PgConnection,
    attempt: Uuid,
    key: &PublicKey<'_>,
    bytes: Option<&[u8]>,
) -> Result<(), ApiError> {
    let reference = key.reference;
    let json = serde_json::json!({
        "strategy": reference.strategy,
        "hash": reference.hash,
        "uri": reference.uri,
        "size": reference.size,
    });
    sqlx::query(
        "INSERT INTO key_material (id, attempt_id, kind, party_index, hash, ref, data)
         VALUES ($1, $2, $3::key_kind, $4, $5, $6, $7)
         ON CONFLICT (attempt_id, kind, party_index)
         DO UPDATE SET hash = EXCLUDED.hash, ref = EXCLUDED.ref, data = EXCLUDED.data",
    )
    .bind(Uuid::now_v7())
    .bind(attempt)
    .bind(key.kind)
    .bind(key.party)
    .bind(reference.hash.as_slice())
    .bind(json)
    .bind(bytes)
    .execute(tx)
    .await
    .map_err(ApiError::internal)?;
    Ok(())
}

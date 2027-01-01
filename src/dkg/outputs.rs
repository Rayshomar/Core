//! Check the final publication, durably store Core's share, then open the no-chain board.

use std::{cell::RefCell, sync::Arc};

use alloy_primitives::{B256, Bytes, keccak256};
use alloy_sol_types::SolValue;
#[cfg(feature = "insecure-dev")]
use dkg::insecure_dev::InsecureDev;
use dkg::{ArtifactRef, Finalized, State};
#[cfg(feature = "insecure-dev")]
use protocol::board::DkgMessage;
use protocol::board::{
    BoardEntry, BoardLogVerifier, Configuration, PublishedKeys, Transition, TransitionAction,
};
use protocol::encoding::{BlobRef, BoardEntryKind, ElectionConfig};
use protocol::fhe::{self, ElectionContext, ObjectKind, TfheParams};
use protocol::ids::AttemptId;
use protocol::sealed_secret::{Kind, SealedSecret};
use sqlx::PgConnection;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::artifacts::{self, invalid};
#[cfg(feature = "insecure-dev")]
use super::ballots::BallotKeys;
use super::rounds::{Session, Step};
use super::{Coordinator, TFHE_VERSION};
use crate::bulletin::{BoardError, BulletinBoard, DbBoard, RoundState};
use crate::elections::transitions::{self, Actor, AttemptState};
use crate::error::ApiError;
use crate::registry::freeze::blob;
#[cfg(feature = "insecure-dev")]
pub(crate) use finishing::DecryptionMaterial;

const VK_LIMIT: u64 = dkg::MAX_BACKEND_PAYLOAD_BYTES as u64;

#[cfg(feature = "insecure-dev")]
mod finishing;

struct PublicKey<'a> {
    kind: &'static str,
    party: Option<i16>,
    reference: &'a BlobRef,
    limit: u64,
}

pub(crate) struct EvaluationMaterial {
    pub(crate) key: Arc<tfhe::ServerKey>,
    #[cfg(feature = "insecure-dev")]
    pub(crate) context: ElectionContext,
    #[cfg(feature = "insecure-dev")]
    pub(super) configuration: Configuration,
    #[cfg(feature = "insecure-dev")]
    keys: PublishedKeys,
    #[cfg(feature = "insecure-dev")]
    pub(crate) ballot_keys: tokio::sync::OnceCell<BallotKeys>,
}

pub(super) enum FinishError {
    Permanent(&'static str),
    MissingCustody,
    Retry(ApiError),
}

impl From<ApiError> for FinishError {
    fn from(error: ApiError) -> Self {
        Self::Retry(error)
    }
}

impl From<BoardError> for FinishError {
    fn from(error: BoardError) -> Self {
        Self::Retry(error.into())
    }
}

impl From<FinishError> for ApiError {
    fn from(error: FinishError) -> Self {
        match error {
            FinishError::Permanent(reason) => invalid(reason),
            FinishError::MissingCustody => invalid("both the DKG snapshot and share are missing"),
            FinishError::Retry(error) => error,
        }
    }
}

impl Coordinator {
    /// Each successful step commits before the next one starts. Publication leaves the snapshot
    /// available for retry. The durable share binds the publication and replaces the snapshot
    /// before the board can open ([KG-13], [DF-05], [DF-06], [DF-23], [SM-06]).
    pub(super) async fn finish(
        &self,
        board: &DbBoard,
        session: &Session,
        config: &ElectionConfig,
        log: &[BoardEntry],
        head: B256,
    ) -> Result<Step, FinishError> {
        let binding = &session.binding;
        let attempt = Uuid::from(binding.attempt);
        let mut publication = Publication::default();
        for entry in log {
            publication
                .observe(entry)
                .map_err(|_| FinishError::Permanent("invalid signed DKG publication history"))?;
        }
        let published = publication.keys.as_ref();
        // Read custody in a short transaction. Artifact I/O and TFHE finalization may take
        // minutes and must not hold the attempt lock or a lifecycle permit ([DF-06], [SM-08]).
        let mut read_tx = self.db.begin().await.map_err(ApiError::internal)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *read_tx)
            .await
            .map_err(ApiError::internal)?;
        let share = self.secrets.read_share(&mut read_tx, binding).await?;
        #[cfg(feature = "insecure-dev")]
        if share.is_none() {
            let probe = self.custody_read_probe.lock().unwrap().take();
            if let Some((entered, release)) = probe {
                entered.notify_one();
                release.notified().await;
            }
        }
        let snapshot = if share.is_none() {
            self.secrets.read_snapshot(&mut read_tx, binding).await?
        } else {
            None
        };
        read_tx.commit().await.map_err(ApiError::internal)?;
        if let Some(share) = share {
            let keys = published.ok_or(FinishError::Permanent(
                "a durable DKG share requires published keys",
            ))?;
            finalized_share(keys, &share).map_err(FinishError::Permanent)?;
            let entries = key_entries(keys, session.storage_strategy, session.params.parties.len())
                .map_err(FinishError::Permanent)?;
            for key in &entries {
                if key.reference.strategy == 3 {
                    artifacts::fetch(&*self.artifacts, key.reference, key.limit).await?;
                }
            }
            let _turn = transitions::turn().await?;
            let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
            if !self
                .lock_finish(&mut tx, board, binding.attempt, head)
                .await?
            {
                return Ok(Step::Continue);
            }
            if self
                .secrets
                .read_share(&mut tx, binding)
                .await?
                .as_deref()
                .map(Vec::as_slice)
                != Some(share.as_slice())
            {
                return Ok(Step::Continue);
            }
            #[cfg(feature = "insecure-dev")]
            let restored = publication
                .restore_inline(&mut tx, attempt, &entries)
                .await?;
            #[cfg(not(feature = "insecure-dev"))]
            let restored = false;
            for key in &entries {
                if key.reference.strategy != 3 && !restored {
                    self.published_bytes(&mut *tx, attempt, key).await?;
                }
            }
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
                return Err(
                    invalid("the open session has no matching finalized transcript").into(),
                );
            }
            board.unlock_dkg(&mut tx).await?;
            transitions::record(
                &mut tx,
                attempt,
                AttemptState::Starting,
                AttemptState::InProgress,
                Actor::Core,
                Some("unlock"),
                None,
            )
            .await?;
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(Step::Changed);
        }

        let snapshot = snapshot.ok_or(FinishError::MissingCustody)?;
        let state: State = serde_json::from_slice(&snapshot)
            .map_err(|_| FinishError::Permanent("the finalized DKG snapshot is invalid"))?;
        if state.party() != binding.party
            || state.params().session_id != binding.session
            || state.params().config_hash != session.params.config_hash
            || state.params().crs_max_bits != session.params.crs_max_bits
            || state.current_round().is_some()
        {
            return Err(FinishError::Permanent(
                "the finalized snapshot does not match the signed DKG session",
            ));
        }
        let (finalized, passphrase, fetched) = self.finalize(state).await?;
        let Some(keys) = published else {
            let keys = self
                .prepare_publication(session, &finalized, fetched)
                .await?;
            let _turn = transitions::turn().await?;
            let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
            if !self
                .lock_finish(&mut tx, board, binding.attempt, head)
                .await?
            {
                return Ok(Step::Continue);
            }
            if self.secrets.read_share(&mut tx, binding).await?.is_some()
                || self
                    .secrets
                    .read_snapshot(&mut tx, binding)
                    .await?
                    .as_deref()
                    .map(Vec::as_slice)
                    != Some(snapshot.as_slice())
            {
                return Ok(Step::Continue);
            }
            for (key, bytes) in key_entries(
                &keys,
                session.storage_strategy,
                session.params.parties.len(),
            )
            .map_err(FinishError::Permanent)?
            .iter()
            .zip(output_bytes(&finalized))
            {
                mirror(
                    &mut tx,
                    attempt,
                    key,
                    (key.reference.strategy != 3).then_some(bytes),
                )
                .await?;
            }
            board.publish_dkg_keys(&mut tx, &keys).await?;
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(Step::Continue);
        };

        if keys.transcriptHash != finalized.transcript_hash
            || keys.vks.len() != finalized.public.verification_keys.len()
        {
            return Err(FinishError::Permanent(
                "the published transcript does not match Core's finalized outputs",
            ));
        }
        let entries = key_entries(keys, session.storage_strategy, session.params.parties.len())
            .map_err(FinishError::Permanent)?;
        let context = context(board, config, keys)?;
        let shape = session.shape.clone();
        let sizes = [keys.ek.size, keys.evk.size, keys.crs.size];
        let vks = keys.vks.clone();
        // Check the independently finalized bytes first. A conflicting signed commitment
        // cannot be fixed by retrying the store, even if its URI is currently unavailable.
        let finalized = tokio::task::spawn_blocking(move || {
            let public = &finalized.public;
            if sizes != [&public.ek, &public.evk, &public.crs].map(|bytes| bytes.len() as u64) {
                return Err(FinishError::Permanent(
                    "the published DKG key sizes do not match Core's outputs",
                ));
            }
            fhe::read_ek(&context, &public.ek).map_err(|_| {
                FinishError::Permanent(
                    "the finalized EK does not match the publication or parameters",
                )
            })?;
            fhe::read_evk(&context, &public.evk).map_err(|_| {
                FinishError::Permanent(
                    "the finalized EvK does not match the publication or parameters",
                )
            })?;
            fhe::read_crs(&context, &shape, &public.crs).map_err(|_| {
                FinishError::Permanent(
                    "the finalized CRS does not match the publication or ballot shape",
                )
            })?;
            if vks
                .iter()
                .zip(&public.verification_keys)
                .any(|(reference, bytes)| !reference.matches(bytes))
            {
                return Err(FinishError::Permanent(
                    "the published VKs do not match Core's outputs",
                ));
            }
            Ok(finalized)
        })
        .await
        .map_err(ApiError::internal)??;

        for key in &entries {
            // A successful dealer fetch already checked this exact EvK reference.
            let fetched_evk = key.kind == "evk" && fetched.as_ref() == Some(key.reference);
            if key.reference.strategy == 3 && !fetched_evk {
                artifacts::fetch(&*self.artifacts, key.reference, key.limit).await?;
            }
        }
        let _turn = transitions::turn().await?;
        let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
        if !self
            .lock_finish(&mut tx, board, binding.attempt, head)
            .await?
        {
            return Ok(Step::Continue);
        }
        if self.secrets.read_share(&mut tx, binding).await?.is_some()
            || self
                .secrets
                .read_snapshot(&mut tx, binding)
                .await?
                .as_deref()
                .map(Vec::as_slice)
                != Some(snapshot.as_slice())
        {
            return Ok(Step::Continue);
        }
        for (key, bytes) in entries.iter().zip(output_bytes(&finalized)) {
            mirror(
                &mut tx,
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
        self.secrets
            .save_final_share(&mut tx, binding, &share)
            .await?;
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(Step::Continue)
    }

    async fn lock_finish(
        &self,
        tx: &mut PgConnection,
        board: &DbBoard,
        attempt: AttemptId,
        head: B256,
    ) -> Result<bool, FinishError> {
        let state: Option<String> = sqlx::query_scalar(
            "SELECT state::text FROM election_attempt WHERE id = $1 FOR NO KEY UPDATE",
        )
        .bind(Uuid::from(attempt))
        .fetch_optional(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        if state.as_deref() != Some("starting") {
            return Ok(false);
        }
        let Some((RoundState::Closed(round), log)) = board.dkg_history(tx).await? else {
            return Ok(false);
        };
        if round.checked_add(1) != Some(self.backend.rounds())
            || log.last().map(|entry| entry.entry_hash) != Some(head)
            || !board.lock_dkg_head(tx, head).await?
        {
            return Ok(false);
        }
        Ok(true)
    }

    async fn finalize(
        &self,
        state: State,
    ) -> Result<(Finalized, Zeroizing<[u8; 32]>, Option<BlobRef>), FinishError> {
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
                .map_err(|error| match error {
                    dkg::Error::Artifact
                    | dkg::Error::Randomness
                    | dkg::Error::Seal(protocol::sealed_secret::Error::Randomness) => {
                        FinishError::Retry(ApiError::internal(error))
                    }
                    _ => {
                        FinishError::Permanent("the DKG backend rejected the finalized transcript")
                    }
                })?;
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
    ) -> Result<PublishedKeys, FinishError> {
        let evk = evk.ok_or(FinishError::Permanent(
            "finalization did not provide an EvK reference",
        ))?;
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
            reference.uri = self.upload_artifact(bytes).await?;
        }
        Ok(reference)
    }

    pub(crate) async fn upload_artifact(&self, bytes: Arc<[u8]>) -> Result<String, ApiError> {
        artifacts::upload(&*self.artifacts, bytes).await
    }

    async fn published_bytes<'e>(
        &self,
        executor: impl sqlx::PgExecutor<'e>,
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
        .fetch_optional(executor)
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

    /// Bounds cold EvK fetches and reads independently of proof verification [BS-19] [BS-24].
    pub(super) async fn read_evaluation_key(
        &self,
        attempt: AttemptId,
    ) -> Result<Arc<EvaluationMaterial>, ApiError> {
        let board = DbBoard::with_clock(
            self.db.clone(),
            self.signer.clone(),
            attempt,
            self.clock.clone(),
        );
        let publication = self.read_key_publication(&board).await?;
        let (configuration, keys) = publication.unlocked_keys()?;
        let context = context(&board, &configuration.config, keys)?;
        let permit = self
            .evaluation_key_loads
            .clone()
            .acquire_owned()
            .await
            .expect("evaluation key permits stay open");
        let (bytes, permit) = artifacts::fetch_checked(
            &*self.artifacts,
            &keys.evk,
            ObjectKind::Evk.size_limit(),
            move |bytes| (bytes, permit),
        )
        .await?;
        let evk = tokio::task::spawn_blocking({
            let context = context.clone();
            move || {
                let _permit = permit;
                fhe::read_evk(&context, &bytes).map_err(ApiError::internal)
            }
        })
        .await
        .map_err(ApiError::internal)??;
        #[cfg(feature = "insecure-dev")]
        self.restore_inline_keys(attempt, &publication, configuration, keys)
            .await?;
        Ok(Arc::new(EvaluationMaterial {
            key: Arc::new(evk),
            #[cfg(feature = "insecure-dev")]
            context,
            #[cfg(feature = "insecure-dev")]
            configuration: configuration.clone(),
            #[cfg(feature = "insecure-dev")]
            keys: keys.clone(),
            #[cfg(feature = "insecure-dev")]
            ballot_keys: Default::default(),
        }))
    }

    async fn read_key_publication(&self, board: &DbBoard) -> Result<Publication, ApiError> {
        let unlock = board
            .first_unlock_seq()
            .await?
            .ok_or_else(|| invalid("the board has no unlock entry"))?;
        let mut history = KeyHistory {
            verifier: BoardLogVerifier::new(self.signer.address(), Some(board.address())),
            publication: Publication::default(),
        };
        let mut from = 0;
        while from <= unlock {
            let page = board.dkg_key_history_page(from, unlock).await?;
            from = page
                .last()
                .ok_or_else(|| invalid("missing signed key publication history"))?
                .seq
                + 1;
            history = tokio::task::spawn_blocking(move || history.verify_page(&page))
                .await
                .map_err(ApiError::internal)??;
        }
        Ok(history.publication)
    }

    #[cfg(feature = "insecure-dev")]
    async fn restore_inline_keys(
        &self,
        attempt: AttemptId,
        publication: &Publication,
        configuration: &Configuration,
        keys: &PublishedKeys,
    ) -> Result<(), ApiError> {
        if publication.has_inline_dealer() {
            let entries = key_entries(
                keys,
                configuration.config.storageStrategy,
                configuration.parties.len(),
            )
            .map_err(invalid)?;
            let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
            publication
                .restore_inline(&mut tx, Uuid::from(attempt), &entries)
                .await?;
            tx.commit().await.map_err(ApiError::internal)?;
        }
        Ok(())
    }

    #[cfg(feature = "insecure-dev")]
    pub(super) async fn public_ballot_inputs(
        &self,
        attempt: AttemptId,
    ) -> Result<protocol::board::BallotInputs, ApiError> {
        let frozen = self.frozen_ballot(attempt).await?;
        let board = self.ballot_board(attempt);
        let history = self.read_key_publication(&board).await?;
        let (configuration, keys) = history.unlocked_keys()?;
        let params = frozen.params(&configuration.config)?.param_bytes().into();
        let (ek, crs) = self.encryption_bytes(attempt, configuration, keys).await?;
        Ok(protocol::board::BallotInputs { params, ek, crs })
    }

    #[cfg(feature = "insecure-dev")]
    async fn encryption_bytes(
        &self,
        attempt: AttemptId,
        configuration: &Configuration,
        keys: &PublishedKeys,
    ) -> Result<(Bytes, Bytes), ApiError> {
        let entries = key_entries(
            keys,
            configuration.config.storageStrategy,
            configuration.parties.len(),
        )
        .map_err(invalid)?;
        let [ek, _, crs, ..] = entries.as_slice() else {
            return Err(invalid("missing signed ballot keys"));
        };
        let attempt = Uuid::from(attempt);
        let ek = self.published_bytes(&self.db, attempt, ek).await?;
        let crs = self.published_bytes(&self.db, attempt, crs).await?;
        Ok((ek, crs))
    }

    #[cfg(feature = "insecure-dev")]
    pub(super) async fn read_ballot_keys(
        &self,
        attempt: AttemptId,
        material: &EvaluationMaterial,
    ) -> Result<BallotKeys, ApiError> {
        let configuration = &material.configuration;
        let config = &configuration.config;
        let frozen = self.frozen_ballot(attempt).await?;
        let shape = frozen.shape(config)?;
        let (ek, crs) = self
            .encryption_bytes(attempt, configuration, &material.keys)
            .await?;
        let context = material.context.clone();
        tokio::task::spawn_blocking(move || {
            let ek = fhe::read_ek(&context, &ek).map_err(ApiError::internal)?;
            let crs = fhe::read_crs(&context, &shape, &crs).map_err(ApiError::internal)?;
            Ok(BallotKeys { shape, ek, crs })
        })
        .await
        .map_err(ApiError::internal)?
    }
}

fn finalized_share<'a>(
    keys: &PublishedKeys,
    share: &'a [u8],
) -> Result<(&'a [u8], SealedSecret), &'static str> {
    let commitment = keccak256(keys.abi_encode());
    let envelope = share
        .get(64..)
        .filter(|_| share.starts_with(commitment.as_slice()))
        .ok_or("the publication does not match the durable share")?;
    let sealed =
        SealedSecret::from_bytes(envelope).map_err(|_| "the durable share envelope is invalid")?;
    if sealed.header.kind != Kind::DecryptionShare {
        return Err("the durable envelope is not a DKG share");
    }
    Ok((&share[32..64], sealed))
}

struct KeyHistory {
    verifier: BoardLogVerifier,
    publication: Publication,
}

impl KeyHistory {
    fn verify_page(mut self, entries: &[BoardEntry]) -> Result<Self, ApiError> {
        for entry in entries {
            self.verifier
                .verify_entry(entry)
                .map_err(|_| invalid("invalid signed key publication history"))?;
            self.publication.observe(entry)?;
        }
        Ok(self)
    }
}

fn output_bytes(finalized: &Finalized) -> impl Iterator<Item = &[u8]> {
    let output = &finalized.public;
    [&*output.ek, &*output.evk, &*output.crs]
        .into_iter()
        .chain(output.verification_keys.iter().map(Vec::as_slice))
}

fn key_entries(
    keys: &PublishedKeys,
    storage_strategy: u8,
    parties: usize,
) -> Result<Vec<PublicKey<'_>>, &'static str> {
    if keys.vks.len() != parties {
        return Err("the board must publish one VK per party in order");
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
        let party = i16::try_from(index + 1).map_err(|_| "published VK index is out of range")?;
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
            storage_strategy
        };
        if reference.strategy != strategy
            || reference.size == 0
            || reference.size > key.limit
            || (strategy == 3 && artifacts::cid(&reference.uri).is_none())
            || (strategy != 3 && !reference.uri.is_empty())
        {
            return Err("invalid published DKG key reference");
        }
    }
    Ok(entries)
}

#[derive(Default)]
struct Publication {
    config: Option<Configuration>,
    keys: Option<PublishedKeys>,
    unlocked: bool,
    #[cfg(feature = "insecure-dev")]
    dealer: Option<DkgMessage>,
}

impl Publication {
    fn unlocked_keys(&self) -> Result<(&Configuration, &PublishedKeys), ApiError> {
        self.config
            .as_ref()
            .zip(self.keys.as_ref())
            .filter(|_| self.unlocked)
            .ok_or_else(|| invalid("the board has no unlocked key publication"))
    }

    fn observe(&mut self, entry: &BoardEntry) -> Result<(), ApiError> {
        if entry.seq == 0 {
            self.config = Some(
                Configuration::abi_decode_validate(&entry.payload).map_err(ApiError::internal)?,
            );
        }
        #[cfg(feature = "insecure-dev")]
        if self
            .config
            .as_ref()
            .is_some_and(|c| c.config.backendId == InsecureDev::ID)
            && entry.kind == u8::from(BoardEntryKind::DkgMessage)
        {
            let message =
                DkgMessage::abi_decode_validate(&entry.payload).map_err(ApiError::internal)?;
            if InsecureDev::is_public_broadcast(&message) {
                if self.dealer.is_some() {
                    return Err(invalid("the inline DKG dealer broadcast is not unique"));
                }
                self.dealer = Some(message);
            }
        }
        if entry.kind != u8::from(BoardEntryKind::Transition) {
            return Ok(());
        }
        let transition =
            Transition::abi_decode_validate(&entry.payload).map_err(ApiError::internal)?;
        match TransitionAction::try_from(transition.action) {
            Ok(TransitionAction::PublishKeys) => {
                if self.keys.is_some() {
                    return Err(invalid("the board has more than one key publication"));
                }
                self.keys = Some(
                    PublishedKeys::abi_decode_validate(&transition.data)
                        .map_err(ApiError::internal)?,
                );
            }
            Ok(TransitionAction::Unlock) if self.keys.is_some() => self.unlocked = true,
            _ => {}
        }
        Ok(())
    }

    #[cfg(feature = "insecure-dev")]
    fn has_inline_dealer(&self) -> bool {
        self.config.as_ref().is_some_and(|c| {
            c.config.backendId == InsecureDev::ID && matches!(c.config.storageStrategy, 1 | 2)
        })
    }

    /// Rebuilds the public mirror from the authenticated dealer broadcast and the signed
    /// publication, including after custody has discarded the snapshot ([KG-13], [DF-05]).
    #[cfg(feature = "insecure-dev")]
    async fn restore_inline(
        &self,
        tx: &mut PgConnection,
        attempt: Uuid,
        entries: &[PublicKey<'_>],
    ) -> Result<bool, FinishError> {
        if !self.has_inline_dealer() {
            return Ok(false);
        }
        let c = self.config.as_ref().expect("checked inline configuration");
        let dealer = self.dealer.as_ref().ok_or(FinishError::Permanent(
            "missing signed DKG dealer broadcast",
        ))?;
        let bytes = InsecureDev::replay_inline_keys(dealer, &c.parties, c.config.storageStrategy)
            .map_err(|_| FinishError::Permanent("invalid signed DKG dealer broadcast"))?;
        let inline = entries
            .iter()
            .filter(|key| key.reference.strategy != 3)
            .zip(&bytes);
        if inline
            .clone()
            .any(|(key, bytes)| !key.reference.matches(bytes))
        {
            return Err(FinishError::Permanent(
                "the signed DKG dealer bytes do not match the publication",
            ));
        }
        for (key, bytes) in inline {
            mirror(tx, attempt, key, Some(bytes)).await?;
        }
        Ok(true)
    }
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
         DO UPDATE SET hash = EXCLUDED.hash, ref = EXCLUDED.ref, data = EXCLUDED.data
         WHERE (key_material.hash, key_material.ref, key_material.data)
            IS DISTINCT FROM (EXCLUDED.hash, EXCLUDED.ref, EXCLUDED.data)",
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

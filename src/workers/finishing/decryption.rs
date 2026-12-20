use ::decryption::{Backend, Partial, insecure_dev::InsecureDev};
use alloy_primitives::{B256, Bytes};
use protocol::board::PartialDecryption;
use protocol::finishing::{
    DEV_PARTIAL_LIMIT, decode_partial, decode_tally, encode_partial, encode_single_choice_result,
    tally_payload_limit,
};

use super::*;
use crate::bulletin::db::FinishingInput;
use crate::bulletin::{DbBoard, Phase, Submitter};
use crate::dkg::DecryptionMaterial;

impl Finishing {
    /// Validates the canonical aggregate before the custody transaction [DF-25] [TD-04]
    /// [TD-05] [TD-17] [SM-05]. Board admission rechecks deadlines and uniqueness on writes.
    pub(super) async fn advance_decryption(
        &self,
        attempt: AttemptId,
        board: &DbBoard,
        input: FinishingInput,
    ) -> Result<(), ApiError> {
        let material = self
            .coordinator
            .decryption_material(attempt, board, &input.config)
            .await?;
        let reference = input.tally.cipherTally.clone();
        let tally_hash = reference.hash;
        let entries = material.entry_count();
        let limit = tally_payload_limit(entries).map_err(ApiError::internal)?;
        let bytes = self
            .coordinator
            .finishing_blob(&reference, input.tally.cipherTallyBytes.clone(), limit)
            .await?;
        let ciphertexts: Arc<[Vec<u8>]> = tokio::task::spawn_blocking({
            let material = material.clone();
            move || {
                let ciphertexts = decode_tally(&bytes, &reference, &material.context, entries)
                    .map_err(ApiError::internal)?;
                Ok::<_, ApiError>(
                    ciphertexts
                        .into_iter()
                        .map(|bytes| bytes.to_vec())
                        .collect(),
                )
            }
        })
        .await
        .map_err(ApiError::internal)??;

        if input.partials.is_empty() {
            return self
                .publish_core_partial(attempt, board, tally_hash, material, ciphertexts)
                .await;
        }

        let mut valid = Vec::new();
        for entry in &input.partials {
            if input.result_quorums.is_empty() && input.findings.contains_key(&entry.leaf) {
                continue;
            }
            let party = input
                .config
                .parties
                .iter()
                .position(|party| party.leaf == entry.leaf)
                .ok_or_else(|| {
                    ApiError::internal(io::Error::other("partial has no frozen party"))
                })?;
            let leaf = entry.leaf;
            let checked = match self
                .check_partial(material.clone(), ciphertexts.clone(), party, entry)
                .await
            {
                Ok(checked) => checked,
                Err(error) => {
                    tracing::warn!(attempt_id = %attempt, party = party + 1, %error,
                        "could not check a posted partial");
                    continue;
                }
            };
            let verified = checked.is_some();
            if input.findings.get(&leaf) != Some(&verified) {
                match board.post_partial_verification(leaf, verified).await {
                    Ok(_) | Err(BoardError::Duplicate) => {}
                    Err(BoardError::WrongPhase(_)) => return Ok(()),
                    Err(error) => tracing::warn!(
                        attempt_id = %attempt, party = party + 1, %error,
                        "could not record informational partial finding"
                    ),
                }
            }
            valid.extend(checked);
        }

        let threshold = input.config.t;
        if valid.len() >= usize::from(threshold) && !input.result_quorums.is_empty() {
            self.publish_result(attempt, board, material, ciphertexts, valid, &input)
                .await?;
        }
        Ok(())
    }

    /// Publishes Core's partial before authority partials can be admitted [TD-11] [DF-26].
    async fn publish_core_partial(
        &self,
        attempt: AttemptId,
        board: &DbBoard,
        tally_hash: B256,
        material: Arc<DecryptionMaterial>,
        ciphertexts: Arc<[Vec<u8>]>,
    ) -> Result<(), ApiError> {
        let strategy = material.context.storage_strategy;
        let Some(partial) = self
            .coordinator
            .create_core_partial(attempt, board, tally_hash, material, ciphertexts)
            .await?
        else {
            return Ok(());
        };
        let (payload, _) = encode_partial(&partial.payload, &partial.proof);
        let mut data = blob(strategy, &payload);
        let payload = if strategy == 3 {
            data.uri = self
                .coordinator
                .upload_artifact(Arc::from(payload.as_ref()))
                .await?;
            Bytes::new()
        } else {
            payload
        };
        let session = protocol::encoding::session_id(board.chain_id(), board.address());
        match board
            .post_partial(
                PartialDecryption {
                    sessionId: session,
                    leaf: B256::ZERO,
                    data,
                    payload,
                },
                Submitter::Operator,
            )
            .await
        {
            Ok(_)
            | Err(BoardError::Duplicate | BoardError::WrongPhase(_) | BoardError::DeadlinePassed) => {
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Checks the signed party's committed share and proof [TD-11] [DF-26]. A temporarily
    /// unavailable off-chain artifact can be retried before a finding is recorded.
    async fn check_partial(
        &self,
        material: Arc<DecryptionMaterial>,
        ciphertexts: Arc<[Vec<u8>]>,
        party: usize,
        entry: &PartialDecryption,
    ) -> Result<Option<Partial>, ApiError> {
        let reference = entry.data.clone();
        if reference.strategy != material.context.storage_strategy
            || reference.size > DEV_PARTIAL_LIMIT as u64
        {
            return Ok(None);
        }
        let bytes = self
            .coordinator
            .finishing_blob(&reference, entry.payload.clone(), DEV_PARTIAL_LIMIT)
            .await?;
        tokio::task::spawn_blocking(move || {
            let (share, proof) =
                decode_partial(&bytes, &reference, InsecureDev.backend_id()).ok()?;
            let partial = Partial {
                party: u16::try_from(party + 1).ok()?,
                payload: share.to_vec(),
                proof: proof.to_vec(),
            };
            let vk = &material.verification_keys[party];
            InsecureDev
                .verify_partial(vk, partial.party, material.tally(&ciphertexts), &partial)
                .then_some(partial)
        })
        .await
        .map_err(ApiError::internal)
    }

    /// Combines the verified distinct parties and encodes the result through the ballot type's
    /// decoder [DF-27] [SM-05]. Both this worker and board admission check the exact hash quorum.
    async fn publish_result(
        &self,
        attempt: AttemptId,
        board: &DbBoard,
        material: Arc<DecryptionMaterial>,
        ciphertexts: Arc<[Vec<u8>]>,
        partials: Vec<Partial>,
        input: &FinishingInput,
    ) -> Result<(), ApiError> {
        let threshold = input.config.t;
        let counted = input.tally.countedCount;
        let outputs = self
            .coordinator
            .decryption_outputs(attempt, &material)
            .await?;
        let (bytes, hash) = tokio::task::spawn_blocking(move || {
            let tally = material.tally(&ciphertexts);
            let counts = InsecureDev
                .combine(&outputs, threshold, tally, &partials)
                .map_err(|_| {
                    ApiError::internal(io::Error::other("could not combine tally partials"))
                })?;
            encode_single_choice_result(&material.params, u64::from(counted), &counts)
                .map_err(ApiError::internal)
        })
        .await
        .map_err(ApiError::internal)??;

        if input.result_quorums.contains(&hash) {
            match board.post_result(bytes).await {
                Ok(_) | Err(BoardError::WrongPhase(Phase::Finished)) => {
                    self.lifecycle.reconcile(attempt).await?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

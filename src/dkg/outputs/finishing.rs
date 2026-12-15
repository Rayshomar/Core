use std::cell::Cell;

use decryption::{Backend, Partial, Tally, insecure_dev::InsecureDev as Decryption};
use protocol::ballot::{Params, SingleChoice};
use protocol::encoding::session_id;
use protocol::fhe::BallotShape;

use super::*;

pub(crate) struct DecryptionMaterial {
    pub(crate) context: ElectionContext,
    pub(crate) params: SingleChoice,
    shape: BallotShape,
    session: B256,
    keys: PublishedKeys,
    dealer: DkgMessage,
    pub(crate) verification_keys: Vec<Vec<u8>>,
}

impl DecryptionMaterial {
    pub(crate) fn tally<'a>(&'a self, entries: &'a [Vec<u8>]) -> Tally<'a> {
        Tally {
            session: self.session,
            context: &self.context,
            entries,
            shape: &self.shape,
            report_invalid: false,
        }
    }

    pub(crate) fn entry_count(&self) -> usize {
        usize::from(self.params.params().candidates)
    }
}

impl Coordinator {
    /// Binds the finishing snapshot to the signed DKG configuration, session and publication.
    /// The ordered VK bytes must match the published references [DF-05] [DF-26].
    pub(crate) async fn decryption_material(
        &self,
        attempt: AttemptId,
        board: &DbBoard,
        config: &Configuration,
    ) -> Result<Arc<DecryptionMaterial>, ApiError> {
        let publication = self.read_key_publication(board).await?;
        let (frozen, keys) = publication.unlocked_keys()?;
        if frozen != config
            || frozen.config.backendId != Decryption.backend_id()
            || self.backend.backend_id() != frozen.config.backendId
            || frozen.config.reportInvalid
        {
            return Err(invalid("unsupported or mismatched Finishing configuration"));
        }
        let session = session_id(board.chain_id(), board.address());
        let dealer = publication
            .dealer
            .as_ref()
            .filter(|entry| entry.sessionId == session)
            .ok_or_else(|| invalid("missing signed dealer broadcast for the approved session"))?;
        let context = context(board, &frozen.config, keys)?;
        let Params::SingleChoice(params) =
            self.frozen_ballot(attempt).await?.params(&frozen.config)?;
        self.restore_inline_keys(attempt, &publication, frozen, keys)
            .await?;
        let refs = key_entries(keys, frozen.config.storageStrategy, frozen.parties.len())
            .map_err(invalid)?;
        let mut verification_keys = Vec::with_capacity(frozen.parties.len());
        for key in &refs[3..] {
            verification_keys.push(
                self.published_bytes(&self.db, Uuid::from(attempt), key)
                    .await?
                    .to_vec(),
            );
        }
        Ok(Arc::new(DecryptionMaterial {
            shape: params.shape(),
            context,
            params,
            session,
            keys: keys.clone(),
            dealer: dealer.clone(),
            verification_keys,
        }))
    }

    pub(crate) async fn finishing_blob(
        &self,
        reference: &BlobRef,
        inline: Bytes,
        limit: usize,
    ) -> Result<Bytes, ApiError> {
        if reference.strategy == 3 {
            artifacts::fetch(&*self.artifacts, reference, limit as u64).await
        } else {
            Ok(inline)
        }
    }

    /// Uses the same session and signed outputs as DKG. The dealer's encrypted client key comes
    /// from its committed broadcast, so the mutable session mirror cannot substitute it [SM-05].
    pub(crate) async fn decryption_outputs(
        &self,
        attempt: AttemptId,
        material: &DecryptionMaterial,
    ) -> Result<dkg::PublicOutputs, ApiError> {
        let parties = material.verification_keys.len();
        let refs = key_entries(&material.keys, material.context.storage_strategy, parties)
            .map_err(invalid)?;
        let [ek, evk, crs, ..] = refs.as_slice() else {
            return Err(invalid("missing signed decryption outputs"));
        };
        let dealer = &material.dealer;
        let bytes = self
            .finishing_blob(
                &dealer.data,
                dealer.payload.clone(),
                dkg::board_payload_limit(InsecureDev::message_limit(
                    dealer.round,
                    dealer.to,
                    parties,
                )),
            )
            .await?;
        let backend_data = InsecureDev::replay_backend_data(dealer, &bytes, parties)
            .map_err(ApiError::internal)?;
        let attempt = Uuid::from(attempt);
        Ok(dkg::PublicOutputs {
            ek: Arc::from(self.published_bytes(&self.db, attempt, ek).await?.as_ref()),
            evk: Arc::from(self.published_bytes(&self.db, attempt, evk).await?.as_ref()),
            crs: Arc::from(self.published_bytes(&self.db, attempt, crs).await?.as_ref()),
            verification_keys: material.verification_keys.clone(),
            backend_data,
        })
    }

    /// Opens only the publication-bound share after the caller validates the exact attested
    /// tally and the custody transaction rechecks the live gate [TD-04] [TD-11] [SM-05].
    pub(crate) async fn create_core_partial(
        &self,
        attempt: AttemptId,
        board: &DbBoard,
        tally_hash: B256,
        material: Arc<DecryptionMaterial>,
        entries: Arc<[Vec<u8>]>,
    ) -> Result<Option<Partial>, ApiError> {
        let party = u16::try_from(material.verification_keys.len()).map_err(ApiError::internal)?;
        let binding = super::super::Binding {
            attempt,
            session: material.session,
            party,
            backend: Decryption.backend_id().into(),
        };
        let Some(share) = self
            .secrets
            .load_tally_share(&binding, board, tally_hash)
            .await?
        else {
            return Ok(None);
        };
        let signer = self.signer.clone();
        let partial = tokio::task::spawn_blocking(move || {
            let (passphrase, sealed) = finalized_share(&material.keys, &share).map_err(invalid)?;
            let sign_error = Cell::new(None);
            let sign = |digest| match signer.sign_hash(digest) {
                Ok(signature) => signature.to_vec(),
                Err(error) => {
                    sign_error.set(Some(error));
                    Vec::new()
                }
            };
            let tally = material.tally(&entries);
            let partial = Decryption.partial_decrypt(&sealed, passphrase, tally, &sign);
            if let Some(error) = sign_error.into_inner() {
                return Err(ApiError::internal(error));
            }
            let partial = partial.map_err(|_| invalid("could not create the operator partial"))?;
            let vk = material
                .verification_keys
                .last()
                .ok_or_else(|| invalid("missing operator VK"))?;
            if !Decryption.verify_partial(vk, party, tally, &partial) {
                return Err(invalid("operator partial does not match the approved VK"));
            }
            Ok(partial)
        })
        .await
        .map_err(ApiError::internal)??;
        Ok(Some(partial))
    }
}

use super::*;

// Partial ABI wrapper: tuple offset, four partial fields, four BlobRef fields and
// the two dynamic lengths. Off-chain references carry a bounded bare CID and no inline bytes.
const DEV_PARTIAL_ENTRY_LIMIT: usize = DEV_PARTIAL_LIMIT + 11 * 32;

pub(crate) struct FinishingInput {
    pub(crate) config: Configuration,
    pub(crate) tally: CipherTally,
    pub(crate) partials: Vec<PartialDecryption>,
    pub(crate) findings: HashMap<B256, bool>,
    pub(crate) result_quorums: HashSet<B256>,
}

impl DbBoard {
    /// Reads one consistent view of the admitted Finishing entries. Verify the signed tally
    /// and replay the approvals of its exact hash before allowing the worker to open custody
    /// [TD-04] [TD-05] [TD-17] [SM-05]. The worker also binds the configuration to the
    /// authenticated DKG history.
    pub(crate) async fn finishing_input(
        &self,
        core_already_posted: bool,
    ) -> BoardResult<Option<FinishingInput>> {
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let state = State::read(&mut tx, self.id()).await?;
        let Some(deadline) = state
            .decryption_deadline
            .filter(|_| state.phase == Phase::Tallying)
        else {
            return Ok(None);
        };
        let config = state.configuration()?;
        let q = usize::from(config.config.verifierPolicy.q);
        let now = u64::try_from((self.clock)()).map_err(internal)?;
        let core_posted = state.partial_parties.contains(&B256::ZERO);
        let has_unchecked = state
            .partial_parties
            .iter()
            .any(|leaf| !state.partial_findings.contains_key(leaf));
        let has_result_quorum = state
            .result_attestation_counts
            .values()
            .any(|&count| count >= q);
        if core_posted != core_already_posted
            || (!core_posted && now > deadline)
            || (core_posted && !has_unchecked && !has_result_quorum)
        {
            return Ok(None);
        }
        let seq = state.posted_tally()?.seq;
        // Check lengths in the same snapshot before transferring any historical partial bytes
        // or signatures into the worker [DF-26]. Public log readers still serve the original rows.
        let oversized: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM board_entry
                            WHERE attempt_id = $1 AND seq > $2 AND kind = 'partial_decryption'
                              AND (octet_length(payload) > $3 OR octet_length(signature) > 65
                                   OR octet_length(submitter_signature) > $4))",
        )
        .bind(self.id())
        .bind(i64::try_from(seq).map_err(internal)?)
        .bind(DEV_PARTIAL_ENTRY_LIMIT as i32)
        .bind(::dkg::MAX_DKG_SIGNATURE_BYTES as i32)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        if oversized {
            return Err(BoardError::InvalidPayload(
                "historical partial exceeds the Finishing snapshot limit",
            ));
        }
        let entries = entries_in(&mut tx, self.id(), seq, None, None).await?;
        tx.commit().await.map_err(internal)?;
        let board = self.clone();
        let config = config.clone();
        tokio::task::spawn_blocking(move || board.verify_finishing_tail(config, entries, deadline))
            .await
            .map_err(internal)?
            .map(Some)
    }

    fn verify_finishing_tail(
        &self,
        config: Configuration,
        entries: Vec<BoardEntry>,
        deadline: u64,
    ) -> BoardResult<FinishingInput> {
        let mut entries = entries.into_iter();
        let tally_entry = entries
            .next()
            .ok_or_else(|| internal("missing signed tally"))?;
        self.authenticate_entry(&tally_entry)?;
        let (tally, counted) =
            CipherTally::decode_logged(&tally_entry.payload).map_err(internal)?;
        let policy = &config.config.verifierPolicy;
        let q = usize::from(policy.q);
        if tally_entry.kind != u8::from(BoardEntryKind::CipherTally)
            || tally_entry.submitter_signature.is_some()
            || policy.minCounted == 0
            || counted.is_none_or(|count| count < policy.minCounted)
            || tally.cipherTally.strategy != config.config.storageStrategy
            || tally.countedList.strategy != inline_strategy(config.config.storageStrategy)
            || q == 0
        {
            return Err(BoardError::InvalidPayload(
                "invalid signed tally or verifier policy",
            ));
        }
        let mut input = FinishingInput {
            config: config.clone(),
            tally,
            partials: Vec::new(),
            findings: HashMap::new(),
            result_quorums: HashSet::new(),
        };
        let session = session_id(self.chain_id(), self.address());
        let windows = &config.config.deadlines;
        let attestation_deadline = tally_entry.timestamp + u64::from(windows.attestationWindowSecs);
        let mut tally_attesters = HashSet::new();
        let mut result_attesters = HashSet::new();
        let mut result_counts = HashMap::<B256, usize>::new();
        let mut seen_parties = HashSet::new();
        let mut opened = None;
        let mut prev = tally_entry;
        for entry in entries {
            self.authenticate_entry(&entry)?;
            if entry.seq != prev.seq + 1 || entry.prev_hash != prev.entry_hash {
                return Err(internal("broken signed Finishing history"));
            }
            match BoardEntryKind::try_from(entry.kind).map_err(internal)? {
                BoardEntryKind::TallyAttestation => {
                    let a = Attestation::abi_decode_validate(&entry.payload).map_err(internal)?;
                    if a.sessionId != session
                        || a.verifier == self.signer.address()
                        || !policy.verifiers.contains(&a.verifier)
                        || !entry
                            .submitter_signature
                            .as_ref()
                            .is_some_and(|sig| verify_attestation(a.verifier, &entry.payload, sig))
                    {
                        return Err(BoardError::InvalidSignature);
                    }
                    match AttestationSubject::try_from(a.subject).map_err(internal)? {
                        AttestationSubject::Tally => {
                            if a.attestedHash != input.tally.cipherTally.hash
                                || entry.timestamp > attestation_deadline
                                || !tally_attesters.insert(a.verifier)
                            {
                                return Err(BoardError::InvalidPayload(
                                    "invalid tally attestation",
                                ));
                            }
                            if tally_attesters.len() == q {
                                opened =
                                    Some(entry.timestamp + u64::from(windows.decryptionWindowSecs));
                            }
                        }
                        AttestationSubject::Result => {
                            let end = opened.ok_or(BoardError::WindowNotOpen)?
                                + u64::from(windows.resultWindowSecs);
                            if entry.timestamp > end || !result_attesters.insert(a.verifier) {
                                return Err(BoardError::InvalidPayload(
                                    "invalid result attestation",
                                ));
                            }
                            let count = result_counts.entry(a.attestedHash).or_default();
                            *count += 1;
                            if *count == q {
                                input.result_quorums.insert(a.attestedHash);
                            }
                        }
                    }
                }
                BoardEntryKind::PartialDecryption => {
                    let p =
                        PartialDecryption::abi_decode_validate(&entry.payload).map_err(internal)?;
                    let authenticated = if p.leaf.is_zero() {
                        entry.submitter_signature.is_none()
                    } else {
                        seen_parties.contains(&B256::ZERO)
                            && config
                                .parties
                                .iter()
                                .find(|party| party.leaf == p.leaf)
                                .zip(entry.submitter_signature.as_ref())
                                .is_some_and(|(party, sig)| {
                                    verify_submitter(party, &entry.payload, sig)
                                })
                    };
                    if !authenticated
                        || p.sessionId != session
                        || opened.is_none_or(|end| entry.timestamp > end)
                        || !seen_parties.insert(p.leaf)
                    {
                        return Err(BoardError::InvalidPayload("invalid signed partial entry"));
                    }
                    input.partials.push(p);
                }
                BoardEntryKind::Transition => {
                    let t = Transition::abi_decode_validate(&entry.payload).map_err(internal)?;
                    if t.action != u8::from(TransitionAction::PartialVerification)
                        || entry.submitter_signature.is_some()
                    {
                        return Err(BoardError::InvalidPayload(
                            "unexpected Finishing transition",
                        ));
                    }
                    let f = PartialVerification::abi_decode_validate(&t.data).map_err(internal)?;
                    input.findings.insert(f.leaf, f.valid);
                }
                _ => return Err(BoardError::InvalidPayload("unexpected Finishing entry")),
            }
            prev = entry;
        }
        if opened != Some(deadline) {
            return Err(BoardError::WindowNotOpen);
        }
        Ok(input)
    }

    fn authenticate_entry(&self, entry: &BoardEntry) -> BoardResult<()> {
        let hash = board_entry_hash(
            entry.seq,
            entry.prev_hash,
            entry.kind,
            &entry.payload,
            entry.timestamp,
        );
        if hash != entry.entry_hash
            || recover(eth_signed_message_hash(hash), &entry.signature)
                != Some(self.signer.address())
        {
            return Err(BoardError::InvalidSignature);
        }
        Ok(())
    }

    /// The caller holds the custody transaction's append lock and has checked the signed tally.
    /// Recheck the live window and operator slot in that transaction [TD-04] [TD-11].
    pub(crate) async fn can_open_partial_share(
        &self,
        tx: &mut PgConnection,
        tally_hash: B256,
    ) -> BoardResult<bool> {
        let state = State::read(tx, self.id()).await?;
        let now = u64::try_from((self.clock)()).map_err(internal)?;
        Ok(state.phase == Phase::Tallying
            && state
                .decryption_deadline
                .is_some_and(|deadline| now <= deadline)
            && !state.partial_parties.contains(&B256::ZERO)
            && state
                .posted_tally()?
                .guard
                .as_ref()
                .is_some_and(|guard| guard.hash == tally_hash))
    }
}

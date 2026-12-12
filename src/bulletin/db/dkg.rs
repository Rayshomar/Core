//! Signed DKG round records and admission on the no-chain board.

use protocol::board::{BROADCAST, DkgRound};

use super::*;

/// The admission window derived from the signed opening and the frozen duration ([KG-12]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RoundWindow {
    pub(crate) round: u16,
    pub(crate) opened_at: u64,
    pub(crate) deadline: u64,
}

#[derive(Clone, Copy, Default)]
pub(crate) enum RoundState {
    #[default]
    NotStarted,
    Open(RoundWindow),
    Closed(u16),
}

impl RoundState {
    pub(super) fn apply(
        &mut self,
        action: TransitionAction,
        data: &[u8],
        timestamp: u64,
        duration: u32,
    ) -> BoardResult<()> {
        let record = DkgRound::abi_decode_validate(data).map_err(internal)?;
        let round = record.round;
        *self = match (action, *self) {
            (TransitionAction::OpenDkgRound, Self::NotStarted) if round == 0 => {
                Self::open(round, timestamp, duration)?
            }
            (TransitionAction::OpenDkgRound, Self::Closed(previous))
                if previous.checked_add(1) == Some(round) =>
            {
                Self::open(round, timestamp, duration)?
            }
            (TransitionAction::CloseDkgRound, Self::Open(window))
                if window.round == round && timestamp >= window.opened_at =>
            {
                Self::Closed(round)
            }
            _ => return Err(BoardError::InvalidPayload("invalid DKG round transition")),
        };
        Ok(())
    }

    fn open(round: u16, timestamp: u64, duration: u32) -> BoardResult<Self> {
        let deadline = timestamp
            .checked_add(u64::from(duration))
            .ok_or_else(|| internal("DKG deadline overflow"))?;
        Ok(Self::Open(RoundWindow {
            round,
            opened_at: timestamp,
            deadline,
        }))
    }
}

impl State {
    pub(super) fn managed_dkg(&self) -> BoardResult<bool> {
        Ok(!self.configuration()?.config.backendId.is_empty())
    }

    pub(super) fn expect_unmanaged_dkg(&self) -> BoardResult<()> {
        self.expect(&[Phase::Locked])?;
        if self.managed_dkg()? {
            return Err(BoardError::ManagedDkg);
        }
        Ok(())
    }

    /// [KG-10] [DF-05] [DF-06] [DF-13] [KG-12]: the signed leaf authenticates the
    /// board entry separately from the ceremony signature inside the payload.
    pub(super) fn check_dkg_message(
        &self,
        message: &DkgMessage,
        submitter: Submitter,
        session: B256,
        now: u64,
    ) -> BoardResult<Vec<u8>> {
        self.expect(&[Phase::Locked])?;
        if message.sessionId != session {
            return Err(BoardError::InvalidPayload("session_id of another board"));
        }
        let configuration = self.configuration()?;
        if !configuration.config.backendId.is_empty() {
            let RoundState::Open(window) = self.rounds else {
                return Err(BoardError::OutsideWindow);
            };
            if window.round != message.round || !(window.opened_at..=window.deadline).contains(&now)
            {
                return Err(BoardError::OutsideWindow);
            }
            // After round-zero approvals, every development dealer route belongs to Core.
            if configuration.config.backendId == ::dkg::INSECURE_DEV_BACKEND_ID
                && message.round != 0
                && !(message.round == ::dkg::INSECURE_DEV_DEALER_ROUND
                    && message.leaf.is_zero()
                    && matches!(submitter, Submitter::Operator))
            {
                return Err(BoardError::InvalidPayload(
                    "invalid development DKG sender route",
                ));
            }
            let recipient = usize::from(message.to);
            if message.to != BROADCAST
                && (message.round == 0 || !(1..=configuration.parties.len()).contains(&recipient))
            {
                return Err(BoardError::InvalidPayload("invalid DKG recipient"));
            }
            let limit = managed_message_limit(configuration, message);
            let encoded_limit = ::dkg::board_payload_limit(limit);
            if limit == 0
                || message.data.size == 0
                || message.data.size > encoded_limit as u64
                || message.payload.len() > encoded_limit
            {
                return Err(BoardError::InvalidPayload(
                    "DKG message exceeds its round limit",
                ));
            }
            if let Submitter::Party { signature } = &submitter
                && signature.len() > ::dkg::MAX_DKG_SIGNATURE_BYTES
            {
                return Err(BoardError::InvalidSignature);
            }
            if !message.has_valid_data(configuration.config.storageStrategy) {
                return Err(BoardError::InvalidPayload("invalid DKG payload reference"));
            }
            if message.data.strategy != 3 {
                ::dkg::check_board_payload(&message.payload, limit)
                    .map_err(|_| BoardError::InvalidPayload("invalid inline DKG payload"))?;
            }
        }
        let encoded = message.abi_encode();
        match submitter {
            Submitter::Operator if message.leaf.is_zero() => {}
            Submitter::Operator => return Err(BoardError::NotAParty),
            Submitter::Party { signature } => {
                let party = configuration
                    .parties
                    .iter()
                    .find(|p| !message.leaf.is_zero() && p.leaf == message.leaf)
                    .ok_or(BoardError::NotAParty)?;
                if !verify_submitter(party, &encoded, &signature) {
                    return Err(BoardError::InvalidSignature);
                }
            }
        }
        // Checked after the sender, so only a party learns what the log holds.
        if self.dkg_keys.contains(&encoded[DKG_KEY]) {
            return Err(BoardError::Duplicate);
        }
        Ok(encoded)
    }
}

fn managed_message_limit(configuration: &Configuration, message: &DkgMessage) -> usize {
    #[cfg(feature = "insecure-dev")]
    use ::dkg::insecure_dev::InsecureDev;

    match (configuration.config.backendId.as_str(), message.round) {
        #[cfg(feature = "insecure-dev")]
        (InsecureDev::ID, round) => {
            InsecureDev::message_limit(round, message.to, configuration.parties.len())
        }
        (_, 0) => ::dkg::MAX_ROUND_ZERO_PAYLOAD_BYTES,
        _ => ::dkg::MAX_BACKEND_PAYLOAD_BYTES,
    }
}

impl DbBoard {
    /// Locates a candidate Unlock using only transition headers. Callers verify the
    /// complete chain through this entry before trusting it ([DF-14], [DF-23]).
    pub(crate) async fn first_unlock_seq(&self) -> BoardResult<Option<u64>> {
        let mut action = [0; 32];
        action[31] = TransitionAction::Unlock.into();
        let seq: Option<i64> = sqlx::query_scalar(
            "SELECT seq FROM board_entry WHERE attempt_id = $1 AND kind = 'transition'
             AND substring(payload FROM 33 FOR 32) = $2 ORDER BY seq LIMIT 1",
        )
        .bind(self.id())
        .bind(action.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        seq.map(|seq| u64::try_from(seq).map_err(internal))
            .transpose()
    }

    /// Reads a bounded page that never selects a payload after the candidate Unlock.
    pub(crate) async fn dkg_key_history_page(
        &self,
        from: u64,
        unlock: u64,
    ) -> BoardResult<Vec<BoardEntry>> {
        let limit = unlock.saturating_sub(from).saturating_add(1).min(16) as i64;
        // A missing sequence cannot make the page select a later payload.
        entries_through(&self.pool, self.id(), from, unlock, limit).await
    }

    /// Reads a signed snapshot without blocking submissions while Core fetches or computes.
    pub(crate) async fn dkg_history(
        &self,
        tx: &mut PgConnection,
    ) -> BoardResult<Option<(RoundState, Vec<BoardEntry>)>> {
        let state = State::read(tx, self.id()).await?;
        if state.phase != Phase::Locked || !state.managed_dkg()? {
            return Ok(None);
        }
        let log = entries_in(tx, self.id(), 0, None, None).await?;
        if log.last().map(|entry| (entry.seq, entry.entry_hash)) != state.head {
            return Ok(None);
        }
        let signer = self.signer.address();
        let address = self.address();
        let log = tokio::task::spawn_blocking(move || {
            protocol::board::verify_log_for_board(&log, signer, address)
                .map_err(|error| internal(format!("invalid signed DKG history: {error:?}")))?;
            Ok::<_, BoardError>(log)
        })
        .await
        .map_err(internal)??;
        Ok(Some((state.rounds, log)))
    }

    /// Acquires the append lock and detects contributions received while a round was checked.
    pub(crate) async fn lock_dkg_head(
        &self,
        tx: &mut PgConnection,
        checked: B256,
    ) -> BoardResult<bool> {
        Self::lock_appends(tx, self.id()).await?;
        Ok(head(tx, self.id())
            .await?
            .is_some_and(|(_, hash)| hash == checked))
    }

    /// Appends a round transition and returns its signed timestamp ([KG-12]).
    pub(crate) async fn record_dkg_round(
        &self,
        tx: &mut PgConnection,
        action: TransitionAction,
        round: u16,
    ) -> BoardResult<u64> {
        let state = State::read(tx, self.id()).await?;
        state.expect(&[Phase::Locked])?;
        let duration = state.configuration()?.config.deadlines.dkgRoundSecs;
        let now = u64::try_from((self.clock)()).map_err(internal)?;
        let data = DkgRound {
            sessionId: session_id(self.chain_id(), self.address()),
            round,
        }
        .abi_encode();
        let mut rounds = state.rounds;
        rounds.apply(action, &data, now, duration)?;
        let payload = Transition {
            action: action.into(),
            reason: String::new(),
            data: data.into(),
        };
        self.insert_entry(
            tx,
            &state,
            BoardEntryKind::Transition,
            payload.abi_encode().into(),
            None,
            now,
        )
        .await?;
        Ok(now)
    }

    /// Uses the same DKG admission and mirror as authority appends. Keep the validated
    /// state in memory across the batch so each slot only advances its head and duplicate
    /// key, instead of replaying the entire board under the append lock ([KG-10], [KG-12]).
    pub(crate) async fn post_core_dkg_batch(
        &self,
        tx: &mut PgConnection,
        messages: Vec<DkgMessage>,
    ) -> BoardResult<()> {
        let mut state = State::read(tx, self.id()).await?;
        let session = session_id(self.chain_id(), self.address());
        for message in messages {
            let now = u64::try_from((self.clock)()).map_err(internal)?;
            let payload = match state.check_dkg_message(&message, Submitter::Operator, session, now)
            {
                Ok(payload) => payload,
                Err(BoardError::OutsideWindow) if matches!(state.rounds, RoundState::Open(window) if now > window.deadline) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            };
            let key = payload[DKG_KEY].to_vec();
            let receipt = self
                .insert_entry(
                    tx,
                    &state,
                    BoardEntryKind::DkgMessage,
                    payload.into(),
                    None,
                    now,
                )
                .await?;
            state.head = Some((receipt.seq, receipt.entry_hash));
            state.dkg_keys.insert(key);
        }
        Ok(())
    }

    /// Records a DKG abort in the same commit as failure and custody cleanup ([KG-12]).
    pub(crate) async fn abort_dkg(
        &self,
        tx: &mut PgConnection,
        reason: String,
        blame: BlobRef,
    ) -> BoardResult<()> {
        let state = State::read(tx, self.id()).await?;
        state.expect(&[Phase::Locked])?;
        let payload = abort_transition(reason, blame).abi_encode().into();
        let now = u64::try_from((self.clock)()).map_err(internal)?;
        self.insert_entry(tx, &state, BoardEntryKind::Transition, payload, None, now)
            .await?;
        Ok(())
    }

    /// Publishes one set of finalized keys while holding the signed DKG head lock ([KG-13]).
    pub(crate) async fn publish_dkg_keys(
        &self,
        tx: &mut PgConnection,
        keys: &PublishedKeys,
    ) -> BoardResult<()> {
        let state = State::read(tx, self.id()).await?;
        state.expect(&[Phase::Locked])?;
        if state.keys_published {
            return Err(BoardError::Duplicate);
        }
        self.record_dkg_output(tx, &state, TransitionAction::PublishKeys, keys.abi_encode())
            .await
    }

    /// Opens a managed board in the same commit as the audited lifecycle transition.
    /// The coordinator holds the append lock and has checked the durable share and public keys
    /// ([KG-13], [DF-06], [SM-06]).
    pub(crate) async fn unlock_dkg(&self, tx: &mut PgConnection) -> BoardResult<()> {
        let state = State::read(tx, self.id()).await?;
        state.expect(&[Phase::Locked])?;
        if !state.keys_published {
            return Err(BoardError::WrongPhase(state.phase));
        }
        self.record_dkg_output(tx, &state, TransitionAction::Unlock, Vec::new())
            .await
    }

    async fn record_dkg_output(
        &self,
        tx: &mut PgConnection,
        state: &State,
        action: TransitionAction,
        data: Vec<u8>,
    ) -> BoardResult<()> {
        let payload = Transition {
            action: action.into(),
            reason: String::new(),
            data: data.into(),
        };
        let now = u64::try_from((self.clock)()).map_err(internal)?;
        self.insert_entry(
            tx,
            state,
            BoardEntryKind::Transition,
            payload.abi_encode().into(),
            None,
            now,
        )
        .await?;
        Ok(())
    }
}

pub(super) fn abort_transition(reason: String, blame: BlobRef) -> Transition {
    Transition {
        action: TransitionAction::Abort.into(),
        reason,
        data: blame.abi_encode().into(),
    }
}

pub(super) async fn mirror_message(
    tx: &mut PgConnection,
    attempt: Uuid,
    configuration: &Configuration,
    entry: &BoardEntry,
) -> BoardResult<()> {
    let message = DkgMessage::abi_decode(&entry.payload).map_err(internal)?;
    let from = tally::party_index(&configuration.parties, message.leaf)?;
    let to = (message.to != BROADCAST)
        .then(|| i16::try_from(message.to))
        .transpose()
        .map_err(internal)?;
    let reference = serde_json::json!({
        "strategy": message.data.strategy,
        "hash": message.data.hash,
        "size": message.data.size,
        "uri": message.data.uri,
    });
    sqlx::query(
        "INSERT INTO dkg_message (id, session_id, round, from_party, to_party,
                                  payload_hash, payload_ref, created_at)
         VALUES ($1, (SELECT id FROM dkg_session WHERE attempt_id = $2), $3, $4, $5,
                 $6, $7, to_timestamp($8))",
    )
    .bind(mirror_id(entry)?)
    .bind(attempt)
    .bind(i32::from(message.round))
    .bind(from)
    .bind(to)
    .bind(message.data.hash.as_slice())
    .bind(reference)
    .bind(i64::try_from(entry.timestamp).map_err(internal)?)
    .execute(tx)
    .await
    .map_err(internal)?;
    Ok(())
}

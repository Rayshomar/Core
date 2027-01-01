//! Interpret only entries authenticated by BoardLogVerifier, in board order.
use super::*;
use protocol::board::{
    AttestationSubject, Ballot, BallotStatus, BallotVerification, DkgRound, Transition,
    TransitionAction,
};
use std::collections::{BTreeMap, HashSet};

/// [TD-06] [TD-07] [TD-08] [SM-15] The q-th distinct, timely tally signature
/// fixes the deadline. Result attestations never contribute.
pub(super) struct Gate {
    hash: B256,
    verifiers: HashSet<Address>,
    votes: HashSet<Address>,
    q: usize,
    posted: u64,
    attest_until: u64,
    duration: u64,
    window: Option<(u64, u64)>,
    pub(super) partials: HashSet<B256>,
}

impl Gate {
    pub(super) fn new(c: &ElectionConfig, hash: B256, count: u32, posted: u64) -> Result<Self> {
        let policy = &c.verifierPolicy;
        ensure!(
            policy.minCounted > 0 && count >= policy.minCounted,
            "too few counted ballots"
        );
        Ok(Self {
            hash,
            verifiers: policy.verifiers.iter().copied().collect(),
            votes: HashSet::new(),
            q: usize::from(policy.q),
            posted,
            attest_until: posted
                .checked_add(c.deadlines.attestationWindowSecs.into())
                .context("attestation overflow")?,
            duration: c.deadlines.decryptionWindowSecs.into(),
            window: None,
            partials: HashSet::new(),
        })
    }

    pub(super) fn attest(&mut self, a: &Attestation, at: u64) -> Result<()> {
        ensure!(self.verifiers.contains(&a.verifier), "unapproved verifier");
        if AttestationSubject::try_from(a.subject)? == AttestationSubject::Result {
            ensure!(self.window.is_some(), "premature result vote");
            return Ok(());
        }
        ensure!(
            a.attestedHash == self.hash
                && (self.posted..=self.attest_until).contains(&at)
                && self.votes.insert(a.verifier),
            "invalid tally attestation"
        );
        if self.votes.len() == self.q {
            self.window = Some((
                at,
                at.checked_add(self.duration)
                    .context("decryption overflow")?,
            ));
        }
        Ok(())
    }

    pub(super) fn partial(&mut self, leaf: B256, at: u64) -> Result<()> {
        ensure!(
            self.window
                .is_some_and(|(start, end)| (start..=end).contains(&at))
                && (leaf.is_zero() || self.partials.contains(&B256::ZERO))
                && self.partials.insert(leaf),
            "out-of-order partial"
        );
        Ok(())
    }

    pub(super) fn open(&self, now: u64) -> Result<bool> {
        let Some((start, end)) = self.window else {
            ensure!(now <= self.attest_until, "attestation deadline passed");
            return Ok(false);
        };
        ensure!((start..=end).contains(&now), "outside decryption window");
        Ok(self.partials.contains(&B256::ZERO))
    }
}

#[derive(Default)]
pub(super) struct History {
    pub(super) genesis: B256,
    pub(super) publication: Option<B256>,
    pub(super) round: Option<(u16, u64, u64)>,
    closed: u16,
    pub(super) messages: BTreeMap<(u16, B256, u16), DkgMessage>,
    pub(super) tally: Option<CipherTally>,
    pub(super) gate: Option<Gate>,
    pub(super) core: Option<PartialDecryption>,
    ballots: Vec<(B256, BallotStatus)>,
}

impl History {
    pub(super) fn read(board: &HttpBoard) -> Result<(board::Snapshot, Self)> {
        let mut history = Self::default();
        let snapshot = board::read_with(board, None, |state, e| {
            use BoardEntryKind as K;
            use TransitionAction as A;
            let c = &state.config.config;
            let at = e.timestamp;
            match K::try_from(e.kind)? {
                K::Configuration => history.genesis = e.entry_hash,
                K::Transition => {
                    let t = Transition::abi_decode_validate(&e.payload)?;
                    match A::try_from(t.action)? {
                        A::OpenDkgRound | A::CloseDkgRound => {
                            let r = DkgRound::abi_decode_validate(&t.data)?.round;
                            ensure!(
                                history.publication.is_none()
                                    && r == history.closed
                                    && r < InsecureDev.rounds(),
                                "unexpected round"
                            );
                            if t.action == u8::from(A::OpenDkgRound) {
                                ensure!(history.round.is_none(), "round already open");
                                history.round = Some((
                                    r,
                                    at,
                                    at.checked_add(c.deadlines.dkgRoundSecs.into())
                                        .context("round overflow")?,
                                ));
                            } else {
                                ensure!(
                                    history
                                        .round
                                        .take()
                                        .is_some_and(|(_, start, _)| start <= at),
                                    "round not open"
                                );
                                history.closed += 1;
                            }
                        }
                        A::PublishKeys => {
                            ensure!(
                                history.closed == InsecureDev.rounds(),
                                "incomplete ceremony"
                            );
                            history.publication = Some(e.entry_hash);
                        }
                        A::Unlock => ensure!(history.publication.is_some(), "missing keys"),
                        A::Close | A::Stop => ensure!(state.phase == "open", "unexpected close"),
                        A::PartialVerification => {
                            ensure!(state.phase == "tallying", "unexpected partial check")
                        }
                        A::Cancel | A::Abort | A::Fail => bail!("attempt terminated"),
                    }
                }
                K::DkgMessage => {
                    let m = DkgMessage::abi_decode_validate(&e.payload)?;
                    let n = state.config.parties.len();
                    let limit = InsecureDev::message_limit(m.round, m.to, n);
                    ensure!(
                        history.round.is_some_and(
                            |(r, start, end)| r == m.round && (start..=end).contains(&at)
                        ) && limit > 0
                            && m.data.size <= dkg::board_payload_limit(limit) as u64
                            && m.has_valid_data(c.storageStrategy)
                            && (m.round == 0
                                || (m.leaf.is_zero()
                                    && (m.to == BROADCAST
                                        || (1..=n).contains(&usize::from(m.to))))),
                        "invalid DKG slot or reference"
                    );
                    ensure!(
                        history
                            .messages
                            .insert((m.round, m.leaf, m.to), m)
                            .is_none(),
                        "duplicate DKG message"
                    );
                }
                K::Ballot => {
                    ensure!(state.phase == "open", "unexpected ballot");
                    history.ballots.push((
                        Ballot::abi_decode_validate(&e.payload)?.leaf,
                        BallotStatus::Pending,
                    ));
                }
                K::BallotVerification => {
                    let batch = BallotVerification::abi_decode_validate(&e.payload)?;
                    for (i, status) in batch.indices.into_iter().zip(batch.statuses) {
                        let (_, current) = history
                            .ballots
                            .get_mut(usize::try_from(i)?)
                            .context("unknown ballot")?;
                        ensure!(
                            *current == BallotStatus::Pending && state.phase != "tallying",
                            "unexpected verdict"
                        );
                        *current = status.try_into()?;
                    }
                }
                K::CipherTally => {
                    ensure!(state.phase == "closed", "unexpected tally");
                    let tally = CipherTally::abi_decode_validate(&e.payload)?;
                    let mut voters = HashSet::new();
                    let mut verified = Vec::new();
                    for (index, (leaf, status)) in history.ballots.iter().enumerate() {
                        ensure!(*status != BallotStatus::Pending, "pending ballot");
                        if *status == BallotStatus::Verified {
                            ensure!(voters.insert(leaf), "repeated counted voter");
                            verified.push(index as u64);
                        }
                    }
                    ensure!(verified == tally.countedIndices, "wrong counted list");
                    history.gate = Some(Gate::new(
                        c,
                        tally.cipherTally.hash,
                        tally.checked_count().context("invalid count")?,
                        at,
                    )?);
                    history.tally = Some(tally);
                }
                K::TallyAttestation => history
                    .gate
                    .as_mut()
                    .context("missing tally")?
                    .attest(&Attestation::abi_decode_validate(&e.payload)?, at)?,
                K::PartialDecryption => {
                    let p = PartialDecryption::abi_decode_validate(&e.payload)?;
                    history
                        .gate
                        .as_mut()
                        .context("missing tally")?
                        .partial(p.leaf, at)?;
                    if p.leaf.is_zero() {
                        history.core = Some(p);
                    }
                }
                K::Result => bail!("attempt finished"),
            }
            Ok(())
        })?;
        Ok((snapshot, history))
    }
}

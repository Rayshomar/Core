//! Interpret only entries authenticated by BoardLogVerifier, in board order.
use super::*;
use protocol::board::{
    AttestationSubject, Ballot, BallotStatus, BallotVerification, DkgRound, ElectionResult,
    Transition, TransitionAction,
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
    enough: bool,
    result_duration: u64,
    results: BTreeMap<Address, B256>,
    window: Option<(u64, u64)>,
    pub(super) partials: HashSet<B256>,
}

impl Gate {
    pub(super) fn new(c: &ElectionConfig, hash: B256, count: u32, posted: u64) -> Result<Self> {
        let gate = Self::from_post(c, hash, count, posted)?;
        ensure!(gate.enough, "too few counted ballots");
        Ok(gate)
    }

    fn from_post(c: &ElectionConfig, hash: B256, count: u32, posted: u64) -> Result<Self> {
        let policy = &c.verifierPolicy;
        Ok(Self {
            enough: policy.minCounted > 0 && count >= policy.minCounted,
            result_duration: c.deadlines.resultWindowSecs.into(),
            results: BTreeMap::new(),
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
        let subject = AttestationSubject::try_from(a.subject)?;
        self.may_sign(subject, a.verifier, at)?;
        if subject == AttestationSubject::Result {
            self.results.insert(a.verifier, a.attestedHash);
            return Ok(());
        }
        ensure!(a.attestedHash == self.hash, "wrong tally attestation");
        self.votes.insert(a.verifier);
        if self.enough && self.votes.len() == self.q {
            self.window = Some((
                at,
                at.checked_add(self.duration)
                    .context("decryption overflow")?,
            ));
        }
        Ok(())
    }

    /// [TD-15] [DF-27] Only votes for this exact result count. Publication may follow the deadline.
    pub(super) fn check_result(
        &self,
        posted: &ElectionResult,
        expected: &[u8],
        at: u64,
    ) -> Result<()> {
        ensure!(
            self.window.is_some_and(|(start, _)| at >= start)
                && posted.result.as_ref() == expected
                && posted.resultHash == keccak256(expected)
                && self
                    .results
                    .values()
                    .filter(|&&h| h == posted.resultHash)
                    .count()
                    >= self.q,
            "wrong result or missing quorum"
        );
        Ok(())
    }

    pub(super) fn may_sign(
        &self,
        subject: AttestationSubject,
        who: Address,
        now: u64,
    ) -> Result<()> {
        ensure!(self.verifiers.contains(&who), "not an approved verifier");
        let (start, end, voted) = match subject {
            AttestationSubject::Tally => {
                (self.posted, self.attest_until, self.votes.contains(&who))
            }
            AttestationSubject::Result => {
                let (start, end) = self.window.context("decryption closed")?;
                (
                    start,
                    end.checked_add(self.result_duration)
                        .context("result deadline overflow")?,
                    self.results.contains_key(&who),
                )
            }
        };
        ensure!(
            !voted && (start..=end).contains(&now),
            "already attested or outside attestation window"
        );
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
    pub(super) ballots: Vec<(B256, BallotStatus, u64)>,
    pub(super) inputs: Vec<Ballot>,
    pub(super) shares: Vec<PartialDecryption>,
    pub(super) result: Option<(ElectionResult, u64)>,
}

impl History {
    pub(super) fn read(board: &HttpBoard) -> Result<(board::Snapshot, Self)> {
        Self::replay(board, false)
    }

    pub(super) fn replay(board: &HttpBoard, audit: bool) -> Result<(board::Snapshot, Self)> {
        let mut submissions = BTreeMap::<B256, (usize, usize)>::new();
        let mut history = Self::default();
        let snapshot = board::read_with(board, None, |state, e| {
            use BoardEntryKind as K;
            use TransitionAction as A;
            let c = &state.config.config;
            let at = e.timestamp;
            ensure!(history.result.is_none(), "entry after final result");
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
                        A::Close | A::Stop => ensure!(
                            state.phase == "open"
                                && (t.action == u8::from(A::Stop) || at >= c.endTime),
                            "unexpected close"
                        ),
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
                    let ballot = Ballot::abi_decode_validate(&e.payload)?;
                    ensure!(
                        (c.startTime..c.endTime).contains(&at),
                        "ballot outside voting window"
                    );
                    let (count, last) = submissions.entry(ballot.leaf).or_default();
                    if c.revotePolicy == 1 && *count > 0 {
                        ensure!(
                            history.ballots[*last].1 == BallotStatus::Rejected,
                            "invalid single retry"
                        );
                    }
                    *count += 1;
                    *last = history.ballots.len();
                    ensure!(
                        *count <= c.maxBallotsPerLeaf as usize,
                        "ballot cap exceeded"
                    );
                    history
                        .ballots
                        .push((ballot.leaf, BallotStatus::Pending, 0));
                    if audit {
                        history.inputs.push(ballot);
                    }
                }
                K::BallotVerification => {
                    ensure!(
                        matches!(state.phase, "open" | "closed")
                            && at
                                <= c.endTime
                                    .saturating_add(u64::from(c.deadlines.verificationWindowSecs)),
                        "verdict outside verification window"
                    );
                    let batch = BallotVerification::abi_decode_validate(&e.payload)?;
                    for ((i, status), witness) in batch
                        .indices
                        .into_iter()
                        .zip(batch.statuses)
                        .zip(batch.witnesses)
                    {
                        let (_, current, reason) = history
                            .ballots
                            .get_mut(usize::try_from(i)?)
                            .context("unknown ballot")?;
                        ensure!(*current == BallotStatus::Pending, "unexpected verdict");
                        *current = status.try_into()?;
                        *reason = witness;
                    }
                }
                K::CipherTally => {
                    ensure!(state.phase == "closed", "unexpected tally");
                    let tally = CipherTally::abi_decode_validate(&e.payload)?;
                    if !audit {
                        let flags: Vec<_> = history
                            .ballots
                            .iter()
                            .map(|(_, s, _)| *s == BallotStatus::Verified)
                            .collect();
                        ensure!(
                            verifier::counted(c.revotePolicy, &history.ballots, &flags)?
                                == tally.countedIndices,
                            "wrong counted list"
                        );
                    }
                    let gate = if audit { Gate::from_post } else { Gate::new };
                    history.gate = Some(gate(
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
                    if audit {
                        history.shares.push(p);
                    } else if p.leaf.is_zero() {
                        history.core = Some(p);
                    }
                }
                K::Result => {
                    ensure!(audit && state.phase == "tallying", "unexpected result");
                    history.result = Some((ElectionResult::abi_decode_validate(&e.payload)?, at));
                }
            }
            Ok(())
        })?;
        Ok((snapshot, history))
    }
}

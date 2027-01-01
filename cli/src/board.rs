//! Verify the signed log through the first page's head, even if later pages grow.

use alloy_primitives::{B256, Bytes};
use alloy_sol_types::SolValue;
use anyhow::{Context, Result, bail, ensure};
use encryption::Inclusion;
use protocol::board::{
    Ballot, BallotStatus, BallotVerification, BoardEntry, BoardLogVerifier, Configuration,
    PublishedKeys, Transition, TransitionAction,
};
use protocol::encoding::BoardEntryKind;

use crate::http::{BoardClient, Receipt};

pub(crate) struct Snapshot {
    pub config: Configuration,
    pub keys: Option<PublishedKeys>,
    pub phase: &'static str,
    pub ballots: u64,
    pub head: B256,
    pub inclusion: Inclusion,
    pub found: Option<Record>,
}

pub(crate) struct Record {
    pub index: u64,
    pub seq: u64,
    pub entry_hash: B256,
    pub signature: Bytes,
    pub status: BallotStatus,
}

impl Record {
    pub fn matches(&self, receipt: &Receipt) -> bool {
        self.seq == receipt.seq
            && self.entry_hash == receipt.entry_hash
            && receipt.head_hash == receipt.entry_hash
            && self.signature == receipt.signature
    }
}

/// [DF-13] [DF-14] [DF-15] Pin the board and operator independently of the HTTP response.
/// Keep at most one page of payloads and the matching ballot's receipt.
pub(crate) fn read(board: &impl BoardClient, target: Option<(B256, B256)>) -> Result<Snapshot> {
    read_with(board, target, |_, _| Ok(()))
}

pub(crate) fn read_with(
    board: &impl BoardClient,
    target: Option<(B256, B256)>,
    mut observe: impl FnMut(&Snapshot, &BoardEntry) -> Result<()>,
) -> Result<Snapshot> {
    let id = board.attempt().board_id();
    let operator = board.operator();
    let mut verifier = BoardLogVerifier::new(operator, Some(id));
    let mut snapshot = None;
    let mut from = 0;
    let mut head = None;
    loop {
        let page = board.page(from)?;
        ensure!(
            page.test_election && page.board_id == id && page.operator == operator,
            "wrong test board or operator"
        );
        ensure!(!page.entries.is_empty(), "empty or truncated board");
        let end = head.get_or_insert(page.head);
        for entry in page.entries {
            verifier
                .verify_entry(&entry)
                .map_err(|err| anyhow::anyhow!("invalid board {err:?}"))?;
            if entry.seq == 0 {
                let config = Configuration::abi_decode_validate(&entry.payload)?;
                ensure!(
                    config.testElection && config.config.coreOperator == operator,
                    "invalid board configuration"
                );
                snapshot = Some(Snapshot {
                    config,
                    keys: None,
                    phase: "locked",
                    ballots: 0,
                    head: end.entry_hash,
                    inclusion: Inclusion::Missing,
                    found: None,
                });
            }
            let current = snapshot.as_mut().context("missing board configuration")?;
            observe(current, &entry)?;
            current.observe(&entry, target)?;
            if entry.seq == end.seq {
                ensure!(entry.entry_hash == end.entry_hash, "board head mismatch");
                return snapshot.context("missing board configuration");
            }
            from = entry.seq + 1;
        }
    }
}

impl Snapshot {
    fn observe(&mut self, entry: &BoardEntry, target: Option<(B256, B256)>) -> Result<()> {
        use BoardEntryKind as Kind;
        use TransitionAction as Action;
        match Kind::try_from(entry.kind)? {
            Kind::Transition => {
                let transition = Transition::abi_decode_validate(&entry.payload)?;
                match Action::try_from(transition.action)? {
                    Action::PublishKeys => {
                        ensure!(
                            self.keys.is_none() && self.phase == "locked",
                            "unexpected publication"
                        );
                        self.keys = Some(PublishedKeys::abi_decode_validate(&transition.data)?);
                    }
                    Action::Unlock if self.phase == "locked" && self.keys.is_some() => {
                        self.phase = "open"
                    }
                    Action::Unlock => bail!("unexpected unlock"),
                    Action::Stop | Action::Close => self.phase = "closed",
                    Action::Cancel => self.phase = "cancelled",
                    Action::Abort | Action::Fail => self.phase = "failed",
                    Action::OpenDkgRound | Action::CloseDkgRound | Action::PartialVerification => {}
                }
            }
            Kind::CipherTally => self.phase = "tallying",
            Kind::Result => self.phase = "finished",
            Kind::Ballot => {
                let ballot = Ballot::abi_decode_validate(&entry.payload)?;
                ensure!(ballot.index == self.ballots, "nonconsecutive ballot index");
                self.ballots += 1;
                if let Some((leaf, hash)) = target
                    && self.found.is_none()
                    && ballot.leaf == leaf
                {
                    self.inclusion =
                        encryption::check_inclusion(leaf, hash, std::slice::from_ref(&ballot));
                    if self.inclusion == Inclusion::Included {
                        self.found = Some(Record {
                            index: ballot.index,
                            seq: entry.seq,
                            entry_hash: entry.entry_hash,
                            signature: entry.signature.clone(),
                            status: BallotStatus::Pending,
                        });
                    }
                }
            }
            Kind::BallotVerification => {
                let batch = BallotVerification::abi_decode_validate(&entry.payload)?;
                for (index, status) in batch.indices.into_iter().zip(batch.statuses) {
                    ensure!(index < self.ballots, "unknown ballot index");
                    let status = BallotStatus::try_from(status)?;
                    ensure!(status != BallotStatus::Pending, "invalid verdict");
                    if let Some(record) = &mut self.found
                        && record.index == index
                    {
                        ensure!(record.status == BallotStatus::Pending, "repeated verdict");
                        record.status = status;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

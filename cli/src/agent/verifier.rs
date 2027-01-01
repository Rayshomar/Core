//! Public no-chain verification and verifier-account attestations (BA-22–BA-24).
use super::*;
use protocol::ballot::tally::CountedBallot;
use protocol::board::{AttestationSubject, BallotStatus};
use protocol::fhe::{self, ElectionKeys};
use protocol::finishing::{
    check_tally_reference, compute_tally, cpu_field, encode_single_choice_result, listed_cpu,
    zero_tally,
};
use std::collections::HashSet;

/// Only an attestation requires a private key. No action accepts a caller-supplied hash.
#[derive(Clone, Copy)]
pub enum Action<'a> {
    /// Reproduce the counted list and tally without posting.
    VerifyTally,
    /// Sign and post a matching tally [SM-18].
    AttestTally(&'a SigningKey),
    /// Sign and post the result computed from verified partials.
    AttestResult(&'a SigningKey),
    /// Audit a finished attempt including its published result and both quorums.
    Verify,
}

/// [SM-17] Check the flags against independent proof outcomes, including rejections.
/// Under last_counts, scan backwards and retain only the newest valid ballot of each leaf.
pub(super) fn counted(
    policy: u8,
    flags: &[(B256, BallotStatus, u64)],
    valid: &[bool],
) -> Result<Vec<u64>> {
    ensure!(
        matches!(policy, 1 | 2) && flags.len() == valid.len(),
        "invalid ballot policy or input"
    );
    let mut seen = HashSet::new();
    let mut indices = Vec::new();
    for (i, &(leaf, status, witness)) in flags.iter().enumerate().rev() {
        let index = u64::try_from(i)?;
        match status {
            BallotStatus::Skipped => {
                ensure!(
                    policy == 2
                        && witness > index
                        && flags.get(usize::try_from(witness)?)
                            == Some(&(leaf, BallotStatus::Verified, 0)),
                    "invalid skip witness at ballot {i}"
                );
            }
            BallotStatus::Verified if valid[i] && witness == 0 => {
                if seen.insert(leaf) {
                    indices.push(index);
                } else {
                    ensure!(policy == 2, "repeated verified voter");
                }
            }
            BallotStatus::Rejected if !valid[i] => {}
            _ => bail!("incorrect verdict at ballot {i}"),
        }
    }
    indices.reverse();
    Ok(indices)
}

/// [SM-18] [DF-25] BoardLogVerifier already authenticated the two posted commitments.
pub(super) fn match_tally(posted: &CipherTally, indices: &[u64], hash: B256) -> Result<()> {
    ensure!(posted.countedIndices == indices, "counted list mismatch");
    ensure!(posted.cipherTally.hash == hash, "cipher tally mismatch");
    Ok(())
}

/// [KG-17] Recover the public outputs from authenticated ceremony slots, never a snapshot.
fn replay(
    kubo: &Api,
    params: &Params,
    history: &History,
    keys: &PublishedKeys,
    strategy: u8,
) -> Result<dkg::PublicOutputs> {
    let mut transcript = Vec::new();
    for round in 0..InsecureDev.rounds() {
        transcript.extend(checked_round(kubo, params, history, round, None)?);
    }
    ensure!(
        transcript.len() == history.messages.len(),
        "unexpected DKG slot"
    );
    let (outputs, hash) =
        InsecureDev::replay_public(params, &transcript, &|r| fetch_evk(kubo, keys, r))?;
    check_publication(keys, &outputs, hash, strategy)?;
    Ok(outputs)
}

/// [BT-15] [BT-16] [BT-17] [SM-17] [SM-18] Re-expand the independently selected
/// ballots through the same canonical computation used by the publication worker.
fn recompute(
    ctx: &ElectionContext,
    ballot: &SingleChoice,
    outputs: &dkg::PublicOutputs,
    history: &History,
    posted: &CipherTally,
) -> Result<Bytes> {
    let shape = ballot.shape();
    let keys = ElectionKeys {
        ek: &fhe::read_ek(ctx, &outputs.ek)?,
        crs: &fhe::read_crs(ctx, &shape, &outputs.crs)?,
        evk: &fhe::read_evk(ctx, &outputs.evk)?,
    };
    let mut valid = Vec::with_capacity(history.inputs.len());
    for b in &history.inputs {
        let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fhe::verify_ballot(ctx, b.leaf, b.payloadHash, &b.payload, &shape, &keys).map(|_| ())
        }))
        .map_err(|_| anyhow::anyhow!("ballot verification panicked"))?;
        match verdict {
            Ok(()) => valid.push(true),
            Err(e @ (fhe::Error::InvalidShape | fhe::Error::NoCastingKey)) => return Err(e.into()),
            Err(_) => valid.push(false),
        }
    }
    let indices = counted(ctx.revote_policy, &history.ballots, &valid)?;
    ensure!(indices == posted.countedIndices, "counted list mismatch");
    let inputs: Vec<_> = indices
        .iter()
        .map(|&idx| {
            let b = &history.inputs[idx as usize];
            CountedBallot {
                leaf: b.leaf,
                weight: b.weight,
                ct: &b.payload,
            }
        })
        .collect();
    let (bytes, hash) = if inputs.is_empty() {
        zero_tally(ctx, shape.0.len(), keys.evk)?
    } else {
        compute_tally(
            ctx,
            &BallotParams::SingleChoice(ballot.clone()),
            &inputs,
            &keys,
        )?
    };
    match_tally(posted, &indices, hash)?;
    Ok(bytes)
}

/// [DF-26] [TD-12] [TD-13] Check every partial against its own ordered VK.
/// Unavailable artifacts stop the audit. Invalid shares do not count towards t.
fn partials(
    kubo: &Api,
    params: &Params,
    history: &History,
    outputs: &dkg::PublicOutputs,
    tally: decryption::Tally<'_>,
) -> Result<Vec<decryption::Partial>> {
    let mut valid = Vec::new();
    for p in &history.shares {
        let index = params
            .parties
            .iter()
            .position(|party| party.leaf == p.leaf)
            .context("unknown partial signer")?;
        let party = u16::try_from(index + 1)?;
        if p.data.size <= DEV_PARTIAL_LIMIT as u64 {
            let bytes = kubo.resolve(&p.data, &p.payload, DEV_PARTIAL_LIMIT)?;
            if let Ok((share, proof)) = decode_partial(&bytes, &p.data, &params.backend_id) {
                let part = decryption::Partial {
                    party,
                    payload: share.to_vec(),
                    proof: proof.to_vec(),
                };
                if Decrypt.verify_partial(&outputs.verification_keys[index], party, tally, &part) {
                    valid.push(part);
                    continue;
                }
            }
        }
        eprintln!("Invalid partial from party {party}");
    }
    ensure!(
        valid.len() >= usize::from(params.t),
        "insufficient valid partials"
    );
    Ok(valid)
}

/// [KG-15] [KG-16] [KG-17] [SM-10] [SM-17] [SM-18] [DF-27] Audit the pinned
/// board from genesis. An attestation is signed only after verifying its exact subject.
pub fn verify(board: &HttpBoard, kubo: &str, action: Action<'_>) -> Result<Value> {
    let kubo = Api::new(kubo)?;
    let (state, history) = History::replay(board, true)?;
    let c = &state.config.config;
    eprintln!("Test election. The insecure-dev backend provides no ballot secrecy.");
    let signing = match action {
        Action::Verify => {
            ensure!(state.phase == "finished", "attempt is not finished");
            None
        }
        Action::VerifyTally => None,
        Action::AttestTally(key) => Some((key, AttestationSubject::Tally)),
        Action::AttestResult(key) => Some((key, AttestationSubject::Result)),
    };
    let posted = history.tally.as_ref().context("no posted tally")?;
    let gate = history
        .gate
        .as_ref()
        .context("missing attestation policy")?;
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|t| t.as_secs())
    };
    let signer = if let Some((key, subject)) = signing {
        ensure!(
            state.phase == "tallying"
                && key.credential().kind() == protocol::encoding::CredentialKind::Secp256k1,
            "expected a verifier account during tallying"
        );
        let who = Address::from_slice(key.credential().value());
        gate.may_sign(subject, who, now()?)?;
        Some((key, subject, who))
    } else {
        None
    };
    let (params, ballot, _) = public_session(board, &state)?;
    let keys = state.keys.as_ref().context("missing keys")?;
    let ctx = context(board, c, keys)?;
    let info = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let listed = listed_cpu(&info);
    let cpu = cpu_field(&info, "model name")
        .next()
        .unwrap_or(std::env::consts::ARCH);
    eprintln!(
        "tally/v1 CPU {cpu}, listed={listed}, {} build {} ({})",
        std::env::consts::OS,
        env!("CARGO_PKG_VERSION"),
        option_env!("CI_COMMIT_SHA").unwrap_or("local")
    );
    ensure!(
        std::panic::catch_unwind(check_tally_reference).unwrap_or(false),
        "tally/v1 self-test failed"
    );
    let outputs = replay(&kubo, &params, &history, keys, c.storageStrategy)?;
    let expected = recompute(&ctx, &ballot, &outputs, &history, posted)?;
    let shape = ballot.shape();
    let bytes = kubo.resolve(
        &posted.cipherTally,
        &posted.cipherTallyBytes,
        tally_payload_limit(shape.0.len())?,
    )?;
    ensure!(bytes == expected, "posted tally differs");
    let mut report = json!({
        "attempt": board.attempt(), "head": state.head, "test_election": true,
        "insecure_dev": true, "backend": c.backendId, "listed": listed,
        "counted": posted.countedCount, "tally_width": c.tallyWidth,
        "tally_hash": posted.cipherTally.hash
    });
    let hash = if matches!(action, Action::Verify | Action::AttestResult(_)) {
        let entries: Vec<_> = decode_tally(&bytes, &posted.cipherTally, &ctx, shape.0.len())?
            .into_iter()
            .map(|b| b.to_vec())
            .collect();
        let tally = decryption::Tally {
            session: params.session_id,
            context: &ctx,
            entries: &entries,
            shape: &shape,
            report_invalid: false,
        };
        let valid = partials(&kubo, &params, &history, &outputs, tally)?;
        let counts = Decrypt
            .combine(&outputs, params.t, tally, &valid[..usize::from(params.t)])
            .map_err(|_| anyhow::anyhow!("could not combine partials"))?;
        let (result, hash) =
            encode_single_choice_result(&ballot, posted.countedCount.into(), &counts)?;
        if let Some((posted, at)) = &history.result {
            gate.check_result(posted, &result, *at)?;
        }
        report["counts"] = json!(counts);
        report["blanks"] = json!(ballot.decode(posted.countedCount.into(), &counts)?.blanks);
        report["valid_partials"] = json!(valid.len());
        report["result_hash"] = json!(hash);
        hash
    } else {
        posted.cipherTally.hash
    };
    if let Some((key, subject, verifier)) = signer {
        ensure!(
            board::read(board, None)?.head == state.head,
            "board changed during verification, retry"
        );
        gate.may_sign(subject, verifier, now()?)?;
        let vote = Attestation {
            sessionId: params.session_id,
            subject: subject.into(),
            verifier,
            attestedHash: hash,
        };
        post(
            board,
            state.head,
            key,
            BoardEntryKind::TallyAttestation,
            vote.abi_encode(),
        )?;
        report["attested_by"] = json!(verifier);
    }
    Ok(report)
}

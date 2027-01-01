//! Native development key holder. All decisions use the independently pinned board.
mod history;
#[cfg(test)]
mod tests;
mod transport;
use transport::post;
pub mod verifier;
use protocol::board::PublishedKeys;

use super::{Api, BoardClient, HttpBoard, board, save_new};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolValue;
use anyhow::{Context, Result, bail, ensure};
use decryption::{Backend as _, insecure_dev::InsecureDev as Decrypt};
use dkg::{Backend, Params, insecure_dev::InsecureDev};
#[cfg(test)]
use history::Gate;
use history::History;
use protocol::ballot::{Params as BallotParams, SingleChoice, min_tally_width};
use protocol::board::{Attestation, BROADCAST, CipherTally, DkgMessage, PartialDecryption};
use protocol::credential::Credential;
use protocol::encoding::{BlobRef, BoardEntryKind, ElectionConfig, session_id};
use protocol::fhe::{ElectionContext, ObjectKind, TfheParams, crs_max_bits};
use protocol::finishing::{
    DEV_PARTIAL_LIMIT, decode_partial, decode_tally, encode_partial, tally_payload_limit,
};
use protocol::merkle::{self, LeafEntry, MerkleTree, Role};
use protocol::sealed_secret::{Kind, MAX_CIPHERTEXT_LEN, SealedSecret};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use signing::SigningKey;
use std::{
    fs,
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(test)]
use transport::read_exact_blob;
use zeroize::Zeroizing;

/// [KG-18] [SM-12] [DF-11] [DF-12] One built-in development signer, one exact
/// canonical development manifest. No released artifacts exist on these test boards (#49).
fn trust(c: &ElectionConfig) -> Result<()> {
    use ring::signature::{ED25519, UnparsedPublicKey};
    const KEY: [u8; 32] =
        alloy_primitives::hex!("a7f77fd3207e591f2fbf8ab61122d5be73498b6bfee7c8111b297c1dbab0d614");
    const SIG: [u8; 64] = alloy_primitives::hex!(
        "56eaba473300fcaacfe4beb93bc43bf81e568492174ee525695cbab93b88d9a6f5112791faa41fca3d7e5a734948e5e7f1af2485150d7151936be6740a0fe904"
    );
    const MANIFEST: &[u8] = br#"{"artifacts":[],"backend_ids":["insecure-dev/v1"],"protocol_version":"","tfhe_version":"1.8.1"}"#;
    UnparsedPublicKey::new(&ED25519, KEY)
        .verify(MANIFEST, &SIG)
        .map_err(|_| anyhow::anyhow!("invalid development manifest"))?;
    let manifest: Value = serde_json::from_slice(MANIFEST)?;
    ensure!(
        c.backendId == InsecureDev::ID
            && manifest["backend_ids"][0] == c.backendId
            && manifest["protocol_version"] == c.protocolVersion
            && manifest["tfhe_version"] == c.tfheVersion
            && c.wasmDigests.is_empty()
            && manifest["artifacts"] == json!([]),
        "untrusted development pins"
    );
    Ok(())
}

/// [BT-11] [BT-12] [TD-09] [SM-10] Never use a reported voter count or weight bound.
fn check_width(entries: &[LeafEntry], value_max: u64, width: u8) -> Result<()> {
    let voters = entries.iter().filter(|e| e.role == u8::from(Role::Voter));
    let count = voters.clone().count() as u64;
    let weight = voters.map(|e| e.weight).max().unwrap_or(0);
    ensure!(
        u16::from(width) >= min_tally_width(count, weight, value_max)?
            && matches!(
                width,
                2 | 4 | 6 | 8 | 10 | 12 | 14 | 16 | 24 | 32 | 40 | 48 | 56 | 64
            ),
        "unsafe tally width"
    );
    Ok(())
}

/// [SM-13] The passphrase and SSK never leave the native host.
pub struct Agent<'a> {
    board: &'a HttpBoard,
    kubo: Api,
    key: &'a SigningKey,
    pass: &'a [u8],
    path: &'a Path,
}

struct Session {
    params: Params,
    ballot: SingleChoice,
    party: u16,
    leaf: B256,
    review: Value,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    genesis: B256,
    session: B256,
    party: u16,
    material: Material,
}

#[derive(Serialize, Deserialize)]
enum Material {
    Joining(Box<dkg::State>),
    Ready {
        publication: B256,
        sealed: Vec<u8>,
        core_vk: Vec<u8>,
    },
}

/// [KG-16] [BT-11] [BT-12] [SM-10] Rebuild the frozen election without private inputs.
fn public_session(
    board: &HttpBoard,
    state: &board::Snapshot,
) -> Result<(Params, SingleChoice, Vec<String>)> {
    let frozen = &state.config;
    let c = &frozen.config;
    trust(c)?;
    let policy = &c.verifierPolicy;
    let mut unique = std::collections::HashSet::new();
    ensure!(
        policy.q > 0
            && usize::from(policy.q) <= policy.verifiers.len()
            && policy.minCounted > 0
            && policy
                .verifiers
                .iter()
                .all(|v| !v.is_zero() && *v != c.coreOperator && unique.insert(*v)),
        "invalid verifier policy"
    );
    ensure!(
        matches!(c.storageStrategy, 1..=3)
            && c.zkComputeLoad == 2
            && c.startTime < c.endTime
            && c.maxBallotsPerLeaf > 0
            && !c.reportInvalid
            && c.dsc.is_zero()
            && c.sacs.is_empty(),
        "unsupported election parameters"
    );
    let bytes = board.get("ballot-params", 4096)?;
    ensure!(c.ballotParams.matches(&bytes), "ballot parameters changed");
    let ballot = BallotParams::from_param_bytes(&bytes)?;
    ensure!(ballot.id() == c.ballotTypeId, "wrong ballot type");
    let BallotParams::SingleChoice(ballot) = ballot;
    let list = board.leaves()?;
    let eligibility = &frozen.eligibility;
    ensure!(
        eligibility.leafList.matches(&list),
        "leaf list commitment mismatch"
    );
    let entries = merkle::decode_leaf_list(&list)?;
    check_width(&entries, ballot.value_max(), c.tallyWidth)?;
    let mut authorities = Vec::new();
    let mut leaves = Vec::new();
    for e in &entries {
        let role = Role::try_from(e.role)?;
        let credential = Credential::new(e.kind.try_into()?, &e.credential)?;
        let leaf = merkle::leaf(role, credential.kind(), credential.value(), e.weight);
        leaves.push(leaf);
        if role == Role::Authority {
            ensure!(e.weight == 0, "invalid authority weight");
            authorities.push(leaf);
        } else {
            ensure!(e.weight > 0, "invalid voter weight");
        }
    }
    ensure!(
        MerkleTree::new(&leaves)?.root() == eligibility.root
            && authorities.len() == eligibility.authorityCount as usize
            && entries.len() - authorities.len() == eligibility.voterCount as usize
            && frozen.parties.len() == authorities.len() + 1
            && (2..=frozen.parties.len()).contains(&usize::from(frozen.t)),
        "invalid eligibility or threshold"
    );
    let mut fingerprints = Vec::new();

    for (i, p) in frozen.parties.iter().enumerate() {
        let spk = Credential::new(p.kind.try_into()?, &p.credential)?;
        fingerprints.push(spk.fingerprint());
        if i == authorities.len() {
            ensure!(
                p.leaf.is_zero()
                    && p.kind == 2
                    && p.credential.as_ref() == c.coreOperator.as_slice(),
                "invalid Core party"
            );
        } else {
            ensure!(
                p.leaf == authorities[i]
                    && matches!(p.kind, 1 | 2)
                    && p.credential.as_ref() != c.coreOperator.as_slice()
                    && p.leaf == merkle::leaf(Role::Authority, spk.kind(), spk.value(), 0),
                "party list mismatch"
            );
        }
    }
    let tfhe = TfheParams::from_id(&c.tfheParams)?;
    let params = Params::from_config(
        session_id(U256::ZERO, board.attempt().board_id()),
        c,
        frozen.parties.clone(),
        frozen.t,
        crs_max_bits(tfhe, &ballot.shape())?.try_into()?,
    );

    Ok((params, ballot, fingerprints))
}

/// Authenticate every required DKG slot, including private messages addressed to others.
fn checked_round(
    kubo: &Api,
    params: &Params,
    history: &History,
    round: u16,
    recipient: Option<u16>,
) -> Result<Vec<dkg::Message>> {
    let verifier = dkg::BoardMessages::new(params, round)?;
    let mut inbox = Vec::new();
    for (i, p) in params.parties.iter().enumerate() {
        for to in dkg::round_recipients(params, &InsecureDev, round, u16::try_from(i + 1)?)? {
            let entry = history
                .messages
                .get(&(round, p.leaf, to))
                .context("missing DKG slot")?;
            let limit = dkg::board_payload_limit(InsecureDev.payload_limit(round, to, params));
            let bytes = kubo.resolve(&entry.data, &entry.payload, limit)?;
            let message = verifier.verify(&InsecureDev, entry, &bytes)?;
            if recipient.is_none() || to == BROADCAST || Some(to) == recipient {
                inbox.push(message);
            }
        }
    }

    Ok(inbox)
}

fn fetch_evk(
    kubo: &Api,
    keys: &PublishedKeys,
    reference: &dkg::ArtifactRef,
) -> std::result::Result<std::sync::Arc<[u8]>, dkg::Error> {
    if keys.evk.strategy != 3
        || keys.evk.size != reference.size
        || keys.evk.hash != reference.hash
        || keys.evk.uri != reference.uri
    {
        return Err(dkg::Error::PublicOutputMismatch("EvK"));
    }
    kubo.fetch(&reference.uri, reference.size, ObjectKind::Evk.size_limit())
        .map(Into::into)
        .map_err(|_| dkg::Error::Artifact)
}

/// [KG-13] [KG-17] Bind the ordered verification keys and every output to the publication.
fn check_publication(
    keys: &PublishedKeys,
    public: &dkg::PublicOutputs,
    transcript_hash: B256,
    strategy: u8,
) -> Result<()> {
    dkg::check_public_outputs(public, [keys.ek.hash, keys.evk.hash, keys.crs.hash])?;
    ensure!(
        keys.transcriptHash == transcript_hash
            && keys.evk.strategy == 3
            && keys.evk.size == public.evk.len() as u64
            && keys.ek.size == public.ek.len() as u64
            && keys.crs.size == public.crs.len() as u64
            && keys.ek.strategy == strategy
            && keys.crs.strategy == strategy
            && keys.vks.len() == public.verification_keys.len()
            && keys
                .vks
                .iter()
                .zip(&public.verification_keys)
                .all(|(r, bytes)| r.strategy == strategy && r.matches(bytes)),
        "published keys or transcript differ"
    );
    Ok(())
}

fn context(board: &HttpBoard, c: &ElectionConfig, keys: &PublishedKeys) -> Result<ElectionContext> {
    let context = ElectionContext {
        chain_id: U256::ZERO,
        bbsc_address: board.attempt().board_id(),
        attempt: 0,
        ballot_type: c.ballotTypeId.clone(),
        params_hash: c.ballotParams.hash,
        ek_hash: keys.ek.hash,
        crs_hash: keys.crs.hash,
        evk_hash: keys.evk.hash,
        tfhe_params: TfheParams::from_id(&c.tfheParams)?,
        revote_policy: c.revotePolicy,
        storage_strategy: c.storageStrategy,
        tally_width: c.tallyWidth,
    };

    Ok(context)
}
impl Agent<'_> {
    /// Select an authority-controlled board, Kubo RPC and private per-attempt file.
    pub fn new<'a>(
        board: &'a HttpBoard,
        kubo: &str,
        key: &'a SigningKey,
        pass: &'a [u8],
        path: &'a Path,
    ) -> Result<Agent<'a>> {
        ensure!(
            key.role() == Role::Authority && !pass.is_empty(),
            "expected an authority key and passphrase"
        );
        Ok(Agent {
            board,
            kubo: Api::new(kubo)?,
            key,
            pass,
            path,
        })
    }

    /// [KG-06] [KG-07] [KG-08] [SM-26] Decode the same configuration that
    /// enters round zero. Rebuild the root and check every authority against it.
    fn session(&self, state: &board::Snapshot) -> Result<Session> {
        let frozen = &state.config;
        let c = &frozen.config;
        let policy = &c.verifierPolicy;
        let eligibility = &frozen.eligibility;
        let (params, ballot, fingerprints) = public_session(self.board, state)?;
        let own = self.key.credential();
        let (index, p) = frozen
            .parties
            .iter()
            .enumerate()
            .find(|(_, p)| p.kind == u8::from(own.kind()) && p.credential.as_ref() == own.value())
            .context("authority key absent from party list")?;
        ensure!(!p.leaf.is_zero(), "invalid Core party");
        let (party, leaf) = (u16::try_from(index + 1)?, p.leaf);
        let d = &c.deadlines;
        let revote = match c.revotePolicy {
            1 => "single",
            2 => "last_counts",
            _ => bail!("unknown re-voting policy"),
        };
        let review = json!({
            "attempt": self.board.attempt(),
            "election_ref": c.electionRef,
            "name": c.name,
            "operator": c.coreOperator,
            "config_hash": params.config_hash,
            "test_election": true,
            "chain_permissioned": c.chainPermissioned,
            "fingerprints": fingerprints,
            "your_party": party,
            "core_party": frozen.parties.len(),
            "threshold": frozen.t,
            "eligibility_root": eligibility.root,
            "voters": eligibility.voterCount,
            "ballot_type": c.ballotTypeId,
            "parameters": ballot,
            "ballot_params_hash": c.ballotParams.hash,
            "tally_width": c.tallyWidth,
            "start_time": c.startTime,
            "end_time": c.endTime,
            "revote_policy": revote,
            "max_ballots_per_leaf": c.maxBallotsPerLeaf,
            "report_invalid": c.reportInvalid,
            "verifiers": policy.verifiers,
            "q": policy.q,
            "min_counted": policy.minCounted,
            "deadlines_seconds": {
                "dkg_round": d.dkgRoundSecs,
                "verification": d.verificationWindowSecs,
                "attestation": d.attestationWindowSecs,
                "decryption": d.decryptionWindowSecs,
                "result": d.resultWindowSecs,
            },
            "backend": c.backendId,
            "tfhe_version": c.tfheVersion,
            "tfhe_params": c.tfheParams,
            "storage_strategy": match c.storageStrategy {1 => "calldata", 2 => "storage", _ => "offchain"},
            "zk_compute_load": "verify",
            "protocol_version": c.protocolVersion,
            "wasm_digests": [],
        });
        Ok(Session {
            params,
            ballot,
            party,
            leaf,
            review,
        })
    }

    /// [KG-08] [SM-27] Save the signed approval and ephemeral secret before posting.
    /// Returning false means wait for the other parties and poll again. Only round zero
    /// sends an authority message on this backend, so replay from it is deterministic.
    pub fn join(&self, approve: impl FnOnce(&Value) -> bool) -> Result<bool> {
        let (state, history) = History::read(self.board)?;
        let s = self.session(&state)?;
        let own = history.messages.get(&(0, s.leaf, BROADCAST));
        let sign = |digest| {
            self.key
                .sign(digest)
                .map(|sig| sig.to_vec())
                .unwrap_or_default()
        };
        let mut saved = if self.path.try_exists()? {
            self.load(&s, &history)?
        } else {
            ensure!(
                own.is_none(),
                "approval exists but local snapshot is missing"
            );
            if history.round.is_none() && history.messages.is_empty() {
                return Ok(false);
            }
            ensure!(
                history.round.is_some_and(|(round, _, _)| round == 0),
                "round zero is closed"
            );
            ensure!(approve(&s.review), "authority declined");
            let (local, approval) = dkg::dkg_init(&s.params, &InsecureDev, s.party, &sign)?;
            dkg::verify_round_zero(&s.params, &approval)?;
            let saved = Saved {
                genesis: history.genesis,
                session: s.params.session_id,
                party: s.party,
                material: Material::Joining(Box::new(local)),
            };
            self.save(&saved)?;
            saved
        };
        let strategy = state.config.config.storageStrategy;
        let mut local = match saved.material {
            Material::Ready { publication, .. } => {
                ensure!(
                    Some(publication) == history.publication,
                    "published keys changed"
                );
                return Ok(true);
            }
            Material::Joining(local) => local,
        };
        let approval = local.outgoing().first().context("missing local approval")?;
        if let Some(entry) = own {
            ensure!(
                entry.data.matches(&approval.board_payload()),
                "conflicting authority approval"
            );
        } else {
            ensure!(
                history.round.is_some_and(|(round, _, _)| round == 0),
                "approval missing after round zero"
            );
            let (data, payload) = self.place(strategy, approval.board_payload().into())?;
            let message = DkgMessage {
                sessionId: s.params.session_id,
                round: 0,
                leaf: s.leaf,
                to: BROADCAST,
                data,
                payload,
            };
            post(
                self.board,
                state.head,
                self.key,
                BoardEntryKind::DkgMessage,
                message.abi_encode(),
            )?;
            return Ok(false);
        }
        let Some(keys) = state.keys else {
            return Ok(false);
        };
        // [KG-10] Authenticate every slot, including messages encrypted for other parties.
        for round in 0..InsecureDev.rounds() {
            let inbox = checked_round(&self.kubo, &s.params, &history, round, Some(s.party))?;
            dkg::dkg_round(&mut local, &InsecureDev, &inbox, &sign)?;
        }
        let output = InsecureDev.finalize(*local, self.pass, &|reference| {
            fetch_evk(&self.kubo, &keys, reference)
        })?;
        // [KG-13] Pin the signed publication, which also commits to the complete log prefix.
        let public = output.public;
        check_publication(&keys, &public, output.transcript_hash, strategy)?;
        saved.material = Material::Ready {
            publication: history.publication.context("missing publication")?,
            sealed: output.sealed_dsk.to_bytes(),
            core_vk: public
                .verification_keys
                .last()
                .context("missing Core verification key")?
                .clone(),
        };
        self.save(&saved)?;
        Ok(true)
    }

    /// [TD-06] [TD-07] [TD-08] [TD-09] [TD-10] [SM-15] Wait for the verified
    /// quorum and Core partial. Recheck time after fetching and decoding, before using the share.
    pub fn decrypt(&self) -> Result<bool> {
        let (state, history) = History::read(self.board)?;
        let s = self.session(&state)?;
        let saved = self.load(&s, &history)?;
        let Material::Ready {
            publication,
            sealed,
            core_vk,
        } = saved.material
        else {
            bail!("finish dkg join first")
        };
        ensure!(
            Some(publication) == history.publication,
            "unapproved board history"
        );
        let Some(gate) = history.gate else {
            return Ok(false);
        };
        let now = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|time| time.as_secs())
        };
        if !gate.open(now()?)? {
            return Ok(false);
        }
        if gate.partials.contains(&s.leaf) {
            return Ok(true);
        }
        let keys = state.keys.context("missing keys")?;
        let c = &state.config.config;
        let context = context(self.board, c, &keys)?;
        let posted = history.tally.context("missing tally")?;
        let shape = s.ballot.shape();
        let n = shape.0.len() + usize::from(c.reportInvalid);
        let bytes = self.kubo.resolve(
            &posted.cipherTally,
            &posted.cipherTallyBytes,
            tally_payload_limit(n)?,
        )?;
        let entries: Vec<_> = decode_tally(&bytes, &posted.cipherTally, &context, n)?
            .into_iter()
            .map(|b| b.to_vec())
            .collect();
        let tally = decryption::Tally {
            session: s.params.session_id,
            context: &context,
            entries: &entries,
            shape: &shape,
            report_invalid: c.reportInvalid,
        };
        let core = history.core.context("missing Core partial")?;
        let bytes = self
            .kubo
            .resolve(&core.data, &core.payload, DEV_PARTIAL_LIMIT)?;
        let (payload, proof) = decode_partial(&bytes, &core.data, &c.backendId)?;
        let party = u16::try_from(s.params.parties.len())?;
        let core = decryption::Partial {
            party,
            payload: payload.to_vec(),
            proof: proof.to_vec(),
        };
        ensure!(
            Decrypt.verify_partial(&core_vk, party, tally, &core),
            "invalid Core partial"
        );
        // Fetching artifacts can take time. If the head moved, evaluate the new
        // history from scratch on the next poll before opening the share.
        if board::read(self.board, None)?.head != state.head {
            return Ok(false);
        }
        ensure!(gate.open(now()?)?, "decryption closed");
        let partial = Decrypt
            .partial_decrypt(
                &SealedSecret::from_bytes(&sealed)?,
                self.pass,
                tally,
                &|digest| {
                    self.key
                        .sign(digest)
                        .map(|sig| sig.to_vec())
                        .unwrap_or_default()
                },
            )
            .map_err(|_| anyhow::anyhow!("partial decryption failed"))?;
        ensure!(
            partial.party == s.party && !partial.proof.is_empty() && gate.open(now()?)?,
            "invalid or late partial"
        );
        let (bytes, _) = encode_partial(&partial.payload, &partial.proof);
        let (data, payload) = self.place(c.storageStrategy, bytes)?;
        let message = PartialDecryption {
            sessionId: s.params.session_id,
            leaf: s.leaf,
            data,
            payload,
        };
        post(
            self.board,
            state.head,
            self.key,
            BoardEntryKind::PartialDecryption,
            message.abi_encode(),
        )?;
        Ok(true)
    }

    fn load(&self, s: &Session, history: &History) -> Result<Saved> {
        let mut bytes = Vec::new();
        fs::File::open(self.path)?
            .take(MAX_CIPHERTEXT_LEN as u64 + 256)
            .read_to_end(&mut bytes)?;
        let secret = Zeroizing::new(
            SealedSecret::from_bytes(&bytes)?.open(Kind::DecryptionShare, self.pass)?,
        );
        let saved: Saved = serde_json::from_slice(&secret).context("invalid agent snapshot")?;
        ensure!(
            saved.genesis == history.genesis
                && saved.session == s.params.session_id
                && saved.party == s.party,
            "board differs from approved attempt"
        );
        Ok(saved)
    }

    fn save(&self, saved: &Saved) -> Result<()> {
        let bytes = Zeroizing::new(serde_json::to_vec(saved)?);
        let sealed =
            SealedSecret::seal(Kind::DecryptionShare, Default::default(), self.pass, &bytes)?;
        let tmp = self
            .path
            .with_added_extension(format!("{}.tmp", std::process::id()));
        save_new(&tmp, &sealed.to_bytes())?;
        if matches!(saved.material, Material::Joining(_)) {
            // Install without replacing a different approval or an existing signing key.
            let result = fs::hard_link(&tmp, self.path);
            fs::remove_file(tmp)?;
            result?;
        } else {
            fs::rename(tmp, self.path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod verifier_tests;

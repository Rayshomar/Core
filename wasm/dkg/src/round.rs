use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

use protocol::board::BROADCAST;
use protocol::encoding::B256;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::hpke::{self, Ciphertext, SecretKey};
use crate::message::bounded_approval;
use crate::{Backend, Error, MAX_DKG_SIGNATURE_BYTES, Message, Outgoing, Params, Received, Round};

/// A local ceremony snapshot. Its serialization contains the ephemeral private key and
/// belongs in the host's authenticated encrypted storage. Only [`Message`]s go on the board.
#[derive(Serialize, Deserialize)]
pub struct State {
    params: Params,
    party: u16,
    current_round: u16,
    rounds: u16,
    secret: SecretKey,
    outgoing: Vec<Message>,
    received: Vec<Message>,
    blame: Vec<Blame>,
    #[serde(default)]
    backend_snapshot: Zeroizing<Vec<u8>>,
}

impl State {
    /// The session parameters originally approved by this party.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// This party's one-based index.
    pub fn party(&self) -> u16 {
        self.party
    }

    /// The round whose inbox will be processed next, or `None` after completion.
    pub fn current_round(&self) -> Option<u16> {
        (self.current_round < self.rounds).then_some(self.current_round)
    }

    /// Already signed messages for the current round, available again after a restart.
    pub fn outgoing(&self) -> &[Message] {
        &self.outgoing
    }

    /// The authenticated local transcript in round, sender and recipient order.
    /// Private entries here contain ciphertexts.
    pub fn received(&self) -> &[Message] {
        &self.received
    }

    /// Opaque backend state persisted in the encrypted local snapshot ([KG-09]).
    pub fn backend_snapshot(&self) -> &[u8] {
        &self.backend_snapshot
    }

    pub(crate) fn receive<'a>(&self, message: &'a Message) -> Result<Received<'a>, Error> {
        let plaintext = if message.to == BROADCAST {
            None
        } else {
            let info = hpke::dkg_info(message.session_id, message.round, self.party);
            let ciphertext = Ciphertext::from_payload(&message.payload)?;
            Some(Zeroizing::new(self.secret.open(&info, &ciphertext)?))
        };
        Ok(Received { message, plaintext })
    }

    fn signed_outgoing(
        &self,
        round: u16,
        payload: Outgoing,
        sign: &dyn Fn(B256) -> Vec<u8>,
        limit: usize,
    ) -> Result<Message, Error> {
        let to = payload.recipient();
        let payload = match payload {
            Outgoing::Broadcast(bytes) => bytes,
            Outgoing::Private { recipient, payload } => {
                let key = self
                    .received
                    .iter()
                    .take_while(|message| message.round == 0)
                    .find(|message| message.from == recipient)
                    .ok_or(Error::UnexpectedMessage)?
                    .round_zero_key()?;
                let info = hpke::dkg_info(self.params.session_id, round, recipient);
                hpke::seal(&key, &info, &payload)?.into_payload()
            }
        };
        if payload.len() > limit {
            return Err(Error::TooLarge);
        }
        sign_message(
            &self.params,
            round,
            self.party,
            to,
            payload,
            B256::ZERO,
            sign,
        )
    }

    fn reject_conflict(&mut self, first: &Message, second: &Message) -> Error {
        if first.payload == second.payload {
            return Error::DuplicateMessage;
        }
        self.blame.push(Blame {
            party: second.from,
            first: first.clone(),
            message: second.clone(),
        });
        Error::ConflictingMessages
    }
}

/// Two different payloads for one message slot, both signed by the same party.
#[derive(Serialize, Deserialize)]
pub struct Blame {
    /// The sender of both messages.
    pub party: u16,
    /// The first signed message for this slot.
    pub first: Message,
    /// The conflicting signed message.
    pub message: Message,
}

/// Starts a session with a freshly generated, signed ephemeral key
/// ([KG-08], [KG-09], [SM-20], [SM-27]).
pub fn dkg_init(
    params: &Params,
    backend: &dyn Backend,
    party: u16,
    sign: &dyn Fn(B256) -> Vec<u8>,
) -> Result<(State, Message), Error> {
    let n = params.parties.len();
    if params.party(party).is_none()
        || n >= usize::from(BROADCAST)
        || !(2..=n).contains(&usize::from(params.t))
    {
        return Err(Error::InvalidParameters);
    }
    let approval = bounded_approval(params)?;
    let rounds = backend.rounds();
    if backend.backend_id() != params.backend_id || rounds == 0 {
        return Err(Error::Backend);
    }
    round_recipients(params, backend, 0, party)?;
    let (secret, public) = SecretKey::generate()?;
    let message = sign_message(
        params,
        0,
        party,
        BROADCAST,
        public.to_vec(),
        approval.commitment(),
        sign,
    )?;
    Ok((
        State {
            params: params.clone(),
            party,
            current_round: 0,
            rounds,
            secret,
            outgoing: vec![message.clone()],
            received: Vec::new(),
            blame: Vec::new(),
            backend_snapshot: Zeroizing::new(Vec::new()),
        },
        message,
    ))
}

/// Checks the signed ephemeral key against the expected session and approval fields
/// ([KG-08], [KG-09], [SM-20], [SM-27]).
pub fn verify_round_zero(params: &Params, message: &Message) -> Result<(), Error> {
    if message.session_id != params.session_id {
        return Err(Error::UnexpectedMessage);
    }
    let approval = bounded_approval(params)?;
    message.round_zero_key()?;
    message.verify_signature(params, || {
        message.signing_hash_with_commitment(approval.commitment())
    })
}

/// Authenticates the complete round inbox and advances local state ([KG-09], [KG-19], [DF-08]).
/// On error the round and signed output stay available for retry. Signed conflicts remain as
/// evidence and stop the ceremony.
pub fn dkg_round(
    state: &mut State,
    backend: &dyn Backend,
    messages: &[Message],
    sign: &dyn Fn(B256) -> Vec<u8>,
) -> Result<Round, Error> {
    dkg_round_with_publisher(state, backend, messages, sign, &|_| Err(Error::Backend))
}

/// Like [`dkg_round`], with a host-supplied upload operation for public objects that
/// must stay off chain ([KG-09], [KG-13], [DF-05]). The returned URI enters the signed
/// broadcast only after the upload succeeds. The host chooses the IPFS implementation.
pub fn dkg_round_with_publisher(
    state: &mut State,
    backend: &dyn Backend,
    messages: &[Message],
    sign: &dyn Fn(B256) -> Vec<u8>,
    publish: &dyn Fn(&[u8]) -> Result<String, Error>,
) -> Result<Round, Error> {
    if backend.backend_id() != state.params.backend_id || backend.rounds() != state.rounds {
        return Err(Error::Backend);
    }
    if !state.blame.is_empty() {
        return Err(Error::ConflictingMessages);
    }
    let round = state.current_round().ok_or(Error::RoundComplete)?;
    let inbox = authenticate_inbox(state, backend, round, messages)?;
    let received = inbox
        .values()
        .map(|message| state.receive(message))
        .collect::<Result<Vec<_>, _>>()?;
    let transition = backend.advance_with_snapshot(state, &received, publish)?;
    let outgoing = transition.outgoing;
    let next = round + 1;
    let done = next == state.rounds;
    let routes = if done {
        BTreeSet::new()
    } else {
        round_recipients(&state.params, backend, next, state.party)?
    };
    let destinations: BTreeSet<_> = outgoing.iter().map(Outgoing::recipient).collect();
    if outgoing.len() != routes.len() || destinations != routes {
        return Err(Error::Backend);
    }
    // Every round-0 approval has passed authentication before it is added to the history.
    // Use that history for encryption, and roll back the history if making outputs fails.
    let received_len = state.received.len();
    state.received.extend(inbox.into_values().cloned());
    let outgoing = outgoing
        .into_iter()
        .map(|payload| {
            let limit = backend.payload_limit(next, payload.recipient(), &state.params);
            state.signed_outgoing(next, payload, sign, limit)
        })
        .collect::<Result<Vec<_>, _>>();
    let outgoing = match outgoing {
        Ok(outgoing) => outgoing,
        Err(error) => {
            state.received.truncate(received_len);
            return Err(error);
        }
    };
    state.current_round = next;
    state.outgoing.clone_from(&outgoing);
    state.backend_snapshot = transition.snapshot;
    Ok(if done {
        Round::Done
    } else {
        Round::Continue(outgoing)
    })
}

/// Returns authenticated evidence of conflicting payloads in the same round slot.
pub fn dkg_blame(state: &State) -> &[Blame] {
    &state.blame
}

/// Validates a backend's recipient list for one sender and round ([KG-09], [KG-12]).
pub fn round_recipients(
    params: &Params,
    backend: &dyn Backend,
    round: u16,
    sender: u16,
) -> Result<BTreeSet<u16>, Error> {
    let destinations = backend.recipients(round, sender, params);
    let routes: BTreeSet<_> = destinations.iter().copied().collect();
    if destinations.len() != routes.len()
        || (round == 0 && (routes.len() != 1 || !routes.contains(&BROADCAST)))
        || routes
            .iter()
            .any(|&to| to != BROADCAST && params.party(to).is_none())
    {
        return Err(Error::Backend);
    }
    Ok(routes)
}

fn sign_message(
    params: &Params,
    round: u16,
    from: u16,
    to: u16,
    payload: Vec<u8>,
    commitment: B256,
    sign: &dyn Fn(B256) -> Vec<u8>,
) -> Result<Message, Error> {
    let mut message = Message {
        session_id: params.session_id,
        round,
        from,
        to,
        payload,
        signature: Vec::new(),
    };
    let digest = message.signing_hash_with_commitment(commitment);
    message.signature = sign(digest);
    message.verify_signature(params, || digest)?;
    Ok(message)
}

fn authenticate_inbox<'a>(
    state: &mut State,
    backend: &dyn Backend,
    round: u16,
    messages: &'a [Message],
) -> Result<BTreeMap<(u16, u16), &'a Message>, Error> {
    let approval = (round == 0)
        .then(|| bounded_approval(&state.params))
        .transpose()?;
    let commitment = OnceCell::new();
    let mut expected = BTreeSet::new();
    for from in 1..BROADCAST {
        if state.params.party(from).is_none() {
            break;
        }
        for to in round_recipients(&state.params, backend, round, from)? {
            if to == BROADCAST || to == state.party {
                expected.insert((from, to));
            }
        }
    }
    let mut inbox = BTreeMap::new();
    for message in messages {
        if message.payload.len() > backend.payload_limit(round, message.to, &state.params)
            || message.signature.len() > MAX_DKG_SIGNATURE_BYTES
        {
            return Err(Error::TooLarge);
        }
        let slot = (message.from, message.to);
        if message.session_id != state.params.session_id
            || message.round != round
            || !expected.contains(&slot)
        {
            return Err(Error::UnexpectedMessage);
        }
        if round == 0 {
            message.round_zero_key()?;
        }
        message.verify_signature(&state.params, || {
            // Hash the shared approval fields once for the whole inbox.
            let commitment = *commitment.get_or_init(|| {
                approval
                    .as_ref()
                    .map_or(B256::ZERO, |fields| fields.commitment())
            });
            message.signing_hash_with_commitment(commitment)
        })?;
        if let Some(first) = inbox.insert(slot, message) {
            return Err(state.reject_conflict(first, message));
        }
        if message.from == state.party {
            let first = state
                .outgoing
                .iter()
                .find(|first| first.to == message.to)
                .ok_or(Error::UnexpectedMessage)?;
            if first.payload != message.payload {
                let first = first.clone();
                return Err(state.reject_conflict(&first, message));
            }
        }
    }
    if inbox.len() != expected.len() {
        return Err(Error::MissingMessages);
    }
    Ok(inbox)
}

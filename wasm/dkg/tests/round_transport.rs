//! Integration of signed board payloads, recipient encryption and round restart.

mod common;

use alloy_primitives::keccak256;
use common::{session, sign};
use dkg::{
    Backend, BackendAdvance, Error, MAX_DKG_SIGNATURE_BYTES, MAX_ROUND_ZERO_BOARD_BYTES,
    MAX_ROUND_ZERO_PAYLOAD_BYTES, Message, Outgoing, Params, Received, Round, State, dkg_init,
    dkg_round,
};
use protocol::board::{BROADCAST, DkgMessage};
use protocol::encoding::BlobRef;
use zeroize::Zeroizing;

struct TwoRounds;

const PRIVATE: &[u8] = b"private contribution";

impl Backend for TwoRounds {
    fn backend_id(&self) -> &str {
        "round-transport-test/v1"
    }

    fn rounds(&self) -> u16 {
        2
    }

    fn recipients(&self, round: u16, party: u16, _: &Params) -> Vec<u16> {
        match (round, party) {
            (0, _) => vec![BROADCAST],
            (1, 3) => vec![BROADCAST, 1],
            _ => Vec::new(),
        }
    }

    fn advance(&self, state: &State, inbox: &[Received<'_>]) -> Result<Vec<Outgoing>, Error> {
        match state.current_round() {
            Some(0) if state.party() == 3 => Ok(vec![
                Outgoing::Broadcast(b"public contribution".to_vec()),
                Outgoing::Private {
                    recipient: 1,
                    payload: Zeroizing::new(PRIVATE.to_vec()),
                },
            ]),
            Some(0) => Ok(Vec::new()),
            Some(1) => {
                let public = if state.party() == 1 {
                    assert_eq!(inbox.len(), 2);
                    assert_eq!(inbox[0].message().to, 1);
                    assert_eq!(inbox[0].payload(), PRIVATE);
                    &inbox[1]
                } else {
                    assert_eq!(inbox.len(), 1);
                    &inbox[0]
                };
                assert_eq!(public.message().to, BROADCAST);
                assert_eq!(public.payload(), b"public contribution");
                Ok(Vec::new())
            }
            _ => Err(Error::Backend),
        }
    }

    fn advance_with_snapshot(
        &self,
        state: &State,
        inbox: &[Received<'_>],
        _publish: &dyn Fn(&[u8]) -> Result<String, Error>,
    ) -> Result<BackendAdvance, Error> {
        let outgoing = self.advance(state, inbox)?;
        let mut snapshot = state.backend_snapshot().to_vec();
        snapshot.push(state.current_round().unwrap() as u8);
        Ok(BackendAdvance {
            outgoing,
            snapshot: Zeroizing::new(snapshot),
        })
    }
}

fn from_board(params: &Params, message: &Message) -> Message {
    let payload = message.board_payload();
    let entry = DkgMessage {
        sessionId: message.session_id,
        round: message.round,
        leaf: params.parties[usize::from(message.from - 1)].leaf,
        to: message.to,
        data: BlobRef {
            hash: keccak256(&payload),
            size: payload.len() as u64,
            strategy: 1,
            uri: String::new(),
        },
        payload: payload.into(),
    };
    Message::from_board(params, &TwoRounds, &entry, &entry.payload).unwrap()
}

/// [DF-05] [KG-09] A matching BlobRef does not waive the round-zero size bound.
#[test]
fn oversized_round_zero_is_rejected_before_decode_or_signature_work() {
    let backend = TwoRounds;
    let (params, keys) = session(backend.backend_id());
    let (mut state, _) = dkg_init(&params, &backend, 1, &|digest| sign(&keys[0], digest)).unwrap();
    let bytes = vec![0; MAX_ROUND_ZERO_BOARD_BYTES + 1];
    let entry = DkgMessage {
        sessionId: params.session_id,
        round: 0,
        leaf: params.parties[0].leaf,
        to: BROADCAST,
        data: BlobRef {
            hash: keccak256(&bytes),
            size: bytes.len() as u64,
            strategy: 1,
            uri: String::new(),
        },
        payload: bytes.clone().into(),
    };
    assert!(matches!(
        Message::from_board(&params, &backend, &entry, &bytes),
        Err(Error::TooLarge)
    ));
    let mut message = dkg_init(&params, &backend, 2, &|digest| sign(&keys[1], digest))
        .unwrap()
        .1;
    message.payload.resize(MAX_ROUND_ZERO_PAYLOAD_BYTES + 1, 0);
    assert!(matches!(
        dkg_round(&mut state, &backend, &[message], &|digest| sign(
            &keys[0], digest
        )),
        Err(Error::TooLarge)
    ));
    let mut message = dkg_init(&params, &backend, 2, &|digest| sign(&keys[1], digest))
        .unwrap()
        .1;
    message.signature.resize(MAX_DKG_SIGNATURE_BYTES + 1, 0);
    assert!(matches!(
        dkg_round(&mut state, &backend, &[message], &|digest| sign(
            &keys[0], digest
        )),
        Err(Error::TooLarge)
    ));
    assert_eq!(state.current_round(), Some(0));
}

/// [KG-09] [KG-19] [DF-08] Round 1 survives a restart and uses the authenticated
/// round-0 key to open a board payload only in the recipient's inbox.
#[test]
fn private_round_resumes_from_a_saved_board_ceremony() {
    let backend = TwoRounds;
    let (params, keys) = session(backend.backend_id());
    let (mut states, approvals): (Vec<_>, Vec<_>) = (1..=3)
        .zip(&keys)
        .map(|(party, key)| {
            dkg_init(&params, &backend, party, &|digest| sign(key, digest)).unwrap()
        })
        .unzip();

    let mut outgoing = Vec::new();
    for (state, key) in states.iter_mut().zip(&keys) {
        let Round::Continue(messages) =
            dkg_round(state, &backend, &approvals, &|digest| sign(key, digest)).unwrap()
        else {
            panic!("the backend has a second round");
        };
        outgoing.extend(messages);
    }
    let ciphertext = outgoing.iter().find(|message| message.to == 1).unwrap();
    assert!(
        !ciphertext
            .payload
            .windows(PRIVATE.len())
            .any(|w| w == PRIVATE)
    );
    let outgoing: Vec<_> = outgoing.iter().map(|m| from_board(&params, m)).collect();
    let snapshot = serde_json::to_vec(&states[0]).unwrap();
    let mut recipient: State = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(recipient.backend_snapshot(), &[0]);
    let sign_recipient = |digest| sign(&keys[0], digest);

    let public = outgoing
        .iter()
        .find(|message| message.to == BROADCAST)
        .unwrap();
    assert!(matches!(
        dkg_round(
            &mut recipient,
            &backend,
            std::slice::from_ref(public),
            &sign_recipient
        ),
        Err(Error::MissingMessages)
    ));
    let mut invalid = outgoing.clone();
    let private = invalid.iter_mut().find(|message| message.to == 1).unwrap();
    private.payload[32] ^= 1;
    private.signature = sign(&keys[2], private.signing_hash(&params));
    assert!(matches!(
        dkg_round(&mut recipient, &backend, &invalid, &sign_recipient),
        Err(Error::Hpke)
    ));
    assert!(matches!(
        dkg_round(&mut recipient, &backend, &outgoing, &sign_recipient).unwrap(),
        Round::Done
    ));
    assert_eq!(recipient.backend_snapshot(), &[0, 1]);

    assert!(matches!(
        dkg_round(&mut states[1], &backend, &outgoing, &|digest| sign(
            &keys[1], digest
        )),
        Err(Error::UnexpectedMessage)
    ));
    assert!(matches!(
        dkg_round(
            &mut states[1],
            &backend,
            std::slice::from_ref(public),
            &|digest| { sign(&keys[1], digest) }
        )
        .unwrap(),
        Round::Done
    ));
}

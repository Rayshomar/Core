use alloy_primitives::keccak256;
use dkg::Params;
use k256::ecdsa::SigningKey;
use protocol::encoding::{
    Address, B256, ElectionConfig, Party, U256, VerifierPolicy, config_hash, session_id,
};

pub const BOARD: Address = Address::repeat_byte(0x39);
pub const TFHE_PARAMS: &str = "message_2_carry_2_ks_pbs_tuniform_2m128/v1";

pub fn sign(key: &SigningKey, digest: B256) -> Vec<u8> {
    let (sig, recovery) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(27 + recovery.to_byte());
    bytes
}

pub fn session(backend_id: &str) -> (Params, [SigningKey; 3]) {
    let keys = [1, 2, 3].map(|i| SigningKey::from_slice(&[i; 32]).unwrap());
    let parties: Vec<_> = keys
        .iter()
        .zip([B256::repeat_byte(1), B256::repeat_byte(2), B256::ZERO])
        .map(|(key, leaf)| {
            let point = key.verifying_key().to_encoded_point(false);
            let address = keccak256(&point.as_bytes()[1..]);
            Party {
                leaf,
                kind: 2,
                credential: address[12..].to_vec().into(),
            }
        })
        .collect();
    let config = ElectionConfig {
        startTime: 1_900_000_000,
        endTime: 1_900_086_400,
        ballotTypeId: "single_choice/v1".into(),
        tfheParams: TFHE_PARAMS.into(),
        backendId: backend_id.into(),
        coreOperator: Address::from_slice(&parties[2].credential),
        verifierPolicy: VerifierPolicy {
            verifiers: [0xa1, 0xa2, 0xa3].map(Address::repeat_byte).into(),
            q: 2,
            minCounted: 3,
        },
        tallyWidth: 8,
        storageStrategy: 1,
        ..Default::default()
    };
    let t = 2;
    let params = Params {
        session_id: session_id(U256::ZERO, BOARD),
        config_hash: config_hash(&config, &parties, t),
        backend_id: config.backendId,
        tfhe_params: config.tfheParams,
        parties,
        t,
        crs_max_bits: 8,
        verifier_policy: config.verifierPolicy,
    };
    (params, keys)
}

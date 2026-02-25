use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct InitPayload {
    pub election_type: u8,
    pub specifications: Vec<Specification>,
}

#[derive(Deserialize, Serialize)]
pub struct Specification {
    pub max_vote: i16,
    pub min_vote: i16,
    pub can_count: i16,
    pub can_group_no: i16,
}

#[derive(Serialize)]
pub struct GetKeysResponse {
    pub public_key: Vec<u8>,
    pub crs: Vec<u8>,
}

#[derive(Deserialize)]
pub struct VerifyVotePayload {
    pub external_voter_id: i32,
    pub encrypted_vote: Vec<u8>,
    pub share_count: i32,
}

#[derive(Deserialize)]
pub struct TestVotePayload {
    pub external_voter_id: i32,
    pub votes: Vec<u8>,
    pub share_count: i32,
}

#[derive(Serialize)]
pub struct GetResultResponse {
    pub results: Vec<u8>,
}

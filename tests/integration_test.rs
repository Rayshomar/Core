use serde_json::json;
use std::collections::HashMap;
use tfhe::zk::{CompactPkeCrs, ZkComputeLoad};
use tfhe::{CompactPublicKey, ProvenCompactCiphertextList};

#[tokio::test]
async fn test_full_election_flow() {
    // Test configuration
    const ELECTION_ID: i32 = 999;
    const NUM_VOTES: usize = 10;
    const VOTE_LENGTH: usize = 10;
    const BASE_URL: &str = "http://localhost:4591";

    // Step 1: Create an election with id 999
    println!("Step 1: Creating election {}", ELECTION_ID);

    let init_payload = json!({
        "election_type": 1,
        "specifications": [
            {
                "max_vote": 100,
                "min_vote": 0,
                "can_count": 10,
                "can_group_no": 1
            }
        ]
    });

    let client = reqwest::Client::new();
    let response = client
        .post(format!("{}/init_key_gen/{}", BASE_URL, ELECTION_ID))
        .json(&init_payload)
        .send()
        .await
        .expect("Failed to create election");

    assert_eq!(
        response.status(),
        201,
        "Election creation failed: {}",
        response.text().await.unwrap()
    );
    println!("✓ Election created successfully");

    // Step 2: Generate 10 votes with length 10 and encrypt them
    println!("\nStep 2: Generating and encrypting {} votes", NUM_VOTES);

    let mut all_votes: Vec<Vec<u8>> = Vec::new();
    let mut expected_sum: Vec<u64> = vec![0; VOTE_LENGTH];

    for i in 0..NUM_VOTES {
        // Generate random votes (0-10 for each position)
        let votes: Vec<u8> = (0..VOTE_LENGTH).map(|j| ((i + j) % 11) as u8).collect();

        // Calculate expected sum
        for (idx, &vote) in votes.iter().enumerate() {
            expected_sum[idx] += vote as u64;
        }

        all_votes.push(votes.clone());

        // Send vote using test_vote endpoint
        let vote_payload = json!({
            "external_voter_id": 1001 + i as i32,
            "votes": votes,
            "share_count": 1
        });

        let response = client
            .post(format!("{}/test_vote/{}", BASE_URL, ELECTION_ID))
            .json(&vote_payload)
            .send()
            .await
            .expect("Failed to submit vote");

        assert_eq!(
            response.status(),
            201,
            "Vote submission failed for voter {}: {}",
            1001 + i,
            response.text().await.unwrap()
        );

        println!("  ✓ Vote {} submitted: {:?}", i + 1, votes);
    }

    println!("\n  Expected sum: {:?}", expected_sum);

    // Step 3: Calculate sum using /calc_sum/999
    println!("\nStep 3: Calculating sum");

    let response = client
        .post(format!("{}/calc_sum/{}", BASE_URL, ELECTION_ID))
        .send()
        .await
        .expect("Failed to calculate sum");

    assert_eq!(
        response.status(),
        200,
        "Sum calculation failed: {}",
        response.text().await.unwrap()
    );
    println!("✓ Sum calculated successfully");

    // Step 4: Decrypt the results using /decrypt_sum/999
    println!("\nStep 4: Decrypting results");

    let response = client
        .post(format!("{}/decrypt_sum/{}", BASE_URL, ELECTION_ID))
        .send()
        .await
        .expect("Failed to decrypt sum");

    assert_eq!(
        response.status(),
        200,
        "Decryption failed: {}",
        response.text().await.unwrap()
    );
    println!("✓ Results decrypted successfully");

    // Step 5: Get the results using /get_result/999 and verify
    println!("\nStep 5: Getting and verifying results");

    let response = client
        .get(format!("{}/get_result/{}", BASE_URL, ELECTION_ID))
        .send()
        .await
        .expect("Failed to get results");

    assert_eq!(
        response.status(),
        200,
        "Failed to get results: {}",
        response.text().await.unwrap()
    );

    let result_json: HashMap<String, Vec<u8>> =
        response.json().await.expect("Failed to parse results JSON");

    let actual_results = result_json
        .get("results")
        .expect("Results field not found")
        .clone();

    println!("  Actual results:   {:?}", actual_results);
    println!("  Expected results: {:?}", expected_sum);

    // Verify the results match expected sum
    assert_eq!(
        actual_results.len(),
        expected_sum.len(),
        "Result length mismatch"
    );

    for (idx, (&actual, &expected)) in actual_results.iter().zip(expected_sum.iter()).enumerate() {
        assert_eq!(
            actual as u64, expected,
            "Mismatch at position {}: expected {}, got {}",
            idx, expected, actual
        );
    }

    println!("\n✓ All results verified successfully!");
    println!("\n========================================");
    println!("Integration test PASSED!");
    println!("========================================");
}

#[tokio::test]
async fn test_election_with_verify_vote() {
    const BASE_URL: &str = "http://localhost:4591";
    const ENCRYPTION_METADATA: &[u8] = b"TFHE-rs encryption";

    // Step 1: Find an unused election ID
    println!("Step 1: Finding unused election ID...");

    let election_id = 1000; // Start from 1000 to avoid conflicts
    println!("✓ Using election ID: {}", election_id);

    // Step 2: Create election with specified specifications
    println!("\nStep 2: Creating election with 3 candidate groups");

    let init_payload = json!({
        "election_type": 0,
        "specifications": [
            {
                "max_vote": 4,
                "min_vote": 2,
                "can_count": 5,
                "can_group_no": 1
            },
            {
                "max_vote": 2,
                "min_vote": 1,
                "can_count": 3,
                "can_group_no": 2
            },
            {
                "max_vote": 1,
                "min_vote": 1,
                "can_count": 2,
                "can_group_no": 3
            }
        ]
    });

    let client = reqwest::Client::new();
    let response = client
        .post(format!("{}/init_key_gen/{}", BASE_URL, election_id))
        .json(&init_payload)
        .send()
        .await
        .expect("Failed to create election");

    assert_eq!(
        response.status(),
        201,
        "Election creation failed: {}",
        response.text().await.unwrap()
    );
    println!("✓ Election created successfully");

    // Step 3: Get public key and CRS for encryption
    println!("\nStep 3: Fetching encryption keys");

    let response = client
        .get(format!("{}/get_keys/{}", BASE_URL, election_id))
        .send()
        .await
        .expect("Failed to get keys");

    assert_eq!(response.status(), 200, "Failed to get keys");

    let keys_json: HashMap<String, Vec<u8>> =
        response.json().await.expect("Failed to parse keys JSON");

    let public_key_bytes = keys_json.get("public_key").expect("public_key not found");
    let crs_bytes = keys_json.get("crs").expect("crs not found");

    let public_key: CompactPublicKey =
        bincode::deserialize(public_key_bytes).expect("Failed to deserialize public key");
    let crs: CompactPkeCrs = bincode::deserialize(crs_bytes).expect("Failed to deserialize CRS");

    println!("✓ Keys fetched and deserialized successfully");

    // Step 4: Generate and encrypt 10 votes
    println!("\nStep 4: Generating and encrypting 10 votes");

    const NUM_VOTES: usize = 10;

    let mut all_votes: Vec<Vec<u8>> = Vec::new();
    let mut expected_sum_per_group: Vec<Vec<u64>> = vec![vec![0; 5], vec![0; 3], vec![0; 2]];
    let mut expected_binary_sum_per_group: Vec<u64> = vec![0, 0, 0];

    // Share counts for each vote (cycle through some values)
    let share_counts = [10, 12, 15, 18, 20, 11, 14, 16, 19, 13];

    for i in 0..NUM_VOTES {
        let share_count = share_counts[i];

        // Generate vote for election_type=0 (binary: 0 or 1)
        // Group 1: 5 candidates, sum should be 2-4
        let mut vote: Vec<u8> = Vec::new();
        let group1_count = 2 + (i % 3); // Will give 2, 3, or 4
        for j in 0..5 {
            let val = if j < group1_count { 1 } else { 0 };
            vote.push(val);
            expected_sum_per_group[0][j] += val as u64;
            if val == 1 {
                expected_binary_sum_per_group[0] += 1;
            }
        }

        // Group 2: 3 candidates, sum should be 1-2
        let group2_count = 1 + (i % 2); // Will give 1 or 2
        for j in 0..3 {
            let val = if j < group2_count { 1 } else { 0 };
            vote.push(val);
            expected_sum_per_group[1][j] += val as u64;
            if val == 1 {
                expected_binary_sum_per_group[1] += 1;
            }
        }

        // Group 3: 2 candidates, sum should be exactly 1
        let group3_count = 1;
        for j in 0..2 {
            let val = if j < group3_count { 1 } else { 0 };
            vote.push(val);
            expected_sum_per_group[2][j] += val as u64;
            if val == 1 {
                expected_binary_sum_per_group[2] += 1;
            }
        }

        all_votes.push(vote.clone());

        // Encrypt the vote
        let mut builder = ProvenCompactCiphertextList::builder(&public_key);
        for &v in &vote {
            builder.push(v);
        }

        let proven_list = builder
            .build_with_proof_packed(&crs, ENCRYPTION_METADATA, ZkComputeLoad::Proof)
            .expect("Failed to build proven compact ciphertext list");

        let encrypted_vote =
            bincode::serialize(&proven_list).expect("Failed to serialize proven list");

        // Submit vote using verify_vote endpoint
        let vote_payload = json!({
            "external_voter_id": 2001 + i as i32,
            "encrypted_vote": encrypted_vote,
            "share_count": share_count
        });

        let response = client
            .post(format!("{}/verify_vote/{}", BASE_URL, election_id))
            .json(&vote_payload)
            .send()
            .await
            .expect("Failed to submit vote");

        assert_eq!(
            response.status(),
            201,
            "Vote verification failed for voter {}: {}",
            2001 + i,
            response.text().await.unwrap()
        );

        println!(
            "  ✓ Vote {} verified and saved: {:?} (share_count: {})",
            i + 1,
            vote,
            share_count
        );
    }

    println!("\n  Expected sums per group:");
    println!(
        "    Group 1: {:?} (binary sum: {})",
        expected_sum_per_group[0], expected_binary_sum_per_group[0]
    );
    println!(
        "    Group 2: {:?} (binary sum: {})",
        expected_sum_per_group[1], expected_binary_sum_per_group[1]
    );
    println!(
        "    Group 3: {:?} (binary sum: {})",
        expected_sum_per_group[2], expected_binary_sum_per_group[2]
    );

    // Step 5: Calculate sum
    println!("\nStep 5: Calculating sum");

    let response = client
        .post(format!("{}/calc_sum/{}", BASE_URL, election_id))
        .send()
        .await
        .expect("Failed to calculate sum");

    assert_eq!(
        response.status(),
        200,
        "Sum calculation failed: {}",
        response.text().await.unwrap()
    );
    println!("✓ Sum calculated successfully");

    // Step 6: Decrypt results
    println!("\nStep 6: Decrypting results");

    let response = client
        .post(format!("{}/decrypt_sum/{}", BASE_URL, election_id))
        .send()
        .await
        .expect("Failed to decrypt sum");

    assert_eq!(
        response.status(),
        200,
        "Decryption failed: {}",
        response.text().await.unwrap()
    );
    println!("✓ Results decrypted successfully");

    // Step 7: Get and verify results
    println!("\nStep 7: Getting and verifying results");

    let response = client
        .get(format!("{}/get_result/{}", BASE_URL, election_id))
        .send()
        .await
        .expect("Failed to get results");

    assert_eq!(
        response.status(),
        200,
        "Failed to get results: {}",
        response.text().await.unwrap()
    );

    #[derive(serde::Deserialize, Debug)]
    struct GroupResult {
        can_group_no: i16,
        results: Vec<u8>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct ResultResponse {
        groups: Vec<GroupResult>,
    }

    let result_response: ResultResponse =
        response.json().await.expect("Failed to parse results JSON");

    println!("\n  Results by group:");
    for group in &result_response.groups {
        println!("    Group {}: {:?}", group.can_group_no, group.results);
    }

    // Verify each group's results
    assert_eq!(result_response.groups.len(), 3, "Expected 3 groups");

    for (idx, group) in result_response.groups.iter().enumerate() {
        let expected_results = &expected_sum_per_group[idx];
        assert_eq!(
            group.results.len(),
            expected_results.len(),
            "Group {} length mismatch",
            group.can_group_no // hey
        );

        for (pos, (&actual, &expected)) in group
            .results
            .iter()
            .zip(expected_results.iter())
            .enumerate()
        {
            assert_eq!(
                actual as u64, expected,
                "Group {} position {} mismatch: expected {}, got {}",
                group.can_group_no, pos, expected, actual
            );
        }
    }

    println!("\n✓ All results verified successfully!");
    println!("\n========================================");
    println!("Verify Vote Integration Test PASSED!");
    println!("========================================");
}

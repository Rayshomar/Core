use serde_json::json;
use std::collections::HashMap;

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

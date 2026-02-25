# Integration Test for Rayshomar CryptoAPI

## Overview

This integration test verifies the complete election flow from creation to result verification.

## Test Flow

1. **Create Election** - Creates an election with ID 999
2. **Submit Votes** - Generates and encrypts 10 votes (each with 10 values) using the `/test_vote` endpoint
3. **Calculate Sum** - Computes the homomorphic sum of all encrypted votes
4. **Decrypt Results** - Decrypts the computed sum
5. **Verify Results** - Retrieves and validates the final results against expected values

## Prerequisites

1. **Database Running**: Ensure PostgreSQL is running with the schema initialized

   ```bash
   cd devDB
   docker-compose up -d
   ```

2. **Server Running**: The API server must be running on `http://localhost:4591`
   ```bash
   cargo run --release
   ```

## Running the Test

In a separate terminal, run:

```bash
cargo test --test integration_test -- --nocapture
```

The `--nocapture` flag shows the detailed output including vote values and results.

## Expected Output

```
Step 1: Creating election 999
✓ Election created successfully

Step 2: Generating and encrypting 10 votes
  ✓ Vote 1 submitted: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
  ✓ Vote 2 submitted: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
  ...
  Expected sum: [45, 55, 65, 75, 85, 95, 105, 115, 125, 135]

Step 3: Calculating sum
✓ Sum calculated successfully

Step 4: Decrypting results
✓ Results decrypted successfully

Step 5: Getting and verifying results
  Actual results:   [45, 55, 65, 75, 85, 95, 105, 115, 125, 135]
  Expected results: [45, 55, 65, 75, 85, 95, 105, 115, 125, 135]

✓ All results verified successfully!

========================================
Integration test PASSED!
========================================
```

## Notes

- Each test run uses election ID 999, so you may need to clean up the database between runs
- The test takes some time to complete due to encryption operations (expect 30-60 seconds)
- External voter IDs are set to 1001-1010
- All votes have `share_count = 1`

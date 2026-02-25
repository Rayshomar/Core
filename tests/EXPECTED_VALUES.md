# Integration Test - Expected Values

## Vote Generation Pattern

The test generates 10 votes, each with 10 values. The pattern is:

```
Vote formula: vote[j] = (i + j) % 11
where i = vote number (0-9), j = position (0-9)
```

## Generated Votes

```
Vote 0 (voter 1001): [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
Vote 1 (voter 1002): [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
Vote 2 (voter 1003): [2, 3, 4, 5, 6, 7, 8, 9, 10, 0]
Vote 3 (voter 1004): [3, 4, 5, 6, 7, 8, 9, 10, 0, 1]
Vote 4 (voter 1005): [4, 5, 6, 7, 8, 9, 10, 0, 1, 2]
Vote 5 (voter 1006): [5, 6, 7, 8, 9, 10, 0, 1, 2, 3]
Vote 6 (voter 1007): [6, 7, 8, 9, 10, 0, 1, 2, 3, 4]
Vote 7 (voter 1008): [7, 8, 9, 10, 0, 1, 2, 3, 4, 5]
Vote 8 (voter 1009): [8, 9, 10, 0, 1, 2, 3, 4, 5, 6]
Vote 9 (voter 1010): [9, 10, 0, 1, 2, 3, 4, 5, 6, 7]
```

## Expected Sum (position-wise)

```
Position 0: 0+1+2+3+4+5+6+7+8+9 = 45
Position 1: 1+2+3+4+5+6+7+8+9+10 = 55
Position 2: 2+3+4+5+6+7+8+9+10+0 = 54... wait, let me recalculate
```

Actually:

- Position 0: 0+1+2+3+4+5+6+7+8+9 = 45
- Position 1: 1+2+3+4+5+6+7+8+9+10 = 55
- Position 2: 2+3+4+5+6+7+8+9+10+0 = 54
- Position 3: 3+4+5+6+7+8+9+10+0+1 = 53
- ... and so on

Wait, this creates a diagonal pattern. Let me recalculate more carefully:

For position j, the sum is:

```
sum[j] = Σ(i=0 to 9) [(i + j) % 11]
```

Let me compute this more carefully in the test code itself to be accurate.

## Verification Process

1. Each vote is encrypted using the `/test_vote` endpoint
2. The encrypted votes are stored in the database
3. The homomorphic sum is calculated
4. The sum is decrypted
5. The final result is compared against the expected sum

All operations maintain the encrypted nature of the votes until decryption at the end.

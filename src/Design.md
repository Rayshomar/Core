# What is
This API serves as a blockchain bridge, a cryptography utility oracle and the Key Coordinator of every module in Rayshomar Core.

# What Part
### Authentication and Authorization
- Main API Authentication
- Other Core API Authentication*
- Authorization?

### Blockchain 
- management of Blockchain NaaS
- management of Accounts
- Finance Management
- Contract Deployment
- Contract Interaction
- Data Fetching from Blockchain

### Core(Business logic)
- Start, Edit, inspect and End Elections logic
- Store Votes as an backup
- Store Keys
- Key Generation management
- WASM module Serving
- No Blockchain mode

### Cryptography
- Ballot Validity check
- Decryption Validity check
- Key Generation 
- Tally Calc
- Tally Partial Decryption 
- Encryption Utils


# Flow
0. Prepare: Gets and Generate PKs for users. Deploy Needed Contracts. Save Needed Data
voters Generate their KP. Send it to 
1. Election Start: Gets Election Data and related info from an authenticated Interface(MainAPI). 
    - Save Election data to DB (and check)
    - Deploy Needed Contracts
    - Start DKG process
    - Send PK to Contract and Save it too.
2. Saving Votes: Voters could Send their vote. Core API validates. Send the Vote to Blockchain
3. End Election: Election Time Stops, Tally is calculated and deployed. DKG Starts. Each Authority Post their Partial Decryption to bc through Core. Results are Posted to Blockchain.

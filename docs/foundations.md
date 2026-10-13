# Rayshomar: Foundations

> **Status:** Academic paper · **Scope:** Rayshomar as a whole voting system: its election model, the properties it aims for and why each building block is needed · **Last updated:** 2026-10-12
>
> This paper predates the current design. Its own text and references are kept as written ([BA-01](adr/Base_Architecture.md#ba-01-decision-records-and-documentation)). Where the design has moved on, a **Current design** callout follows the passage it concerns; the [paper-alignment review](reviews/2026-10-12-paper-alignment-review.md) explains each one. For the system as designed, start with the [overview](overview.md); for its guarantees, read the [security model](security-model.md). The design docs use this paper's notation ([overview §12.4](overview.md#124-notation)).

---

**Rayshomar** (romanized: _Rāy Shomār_, lit. 'vote counter') is an online, privacy-preserving yet transparent Voting System that utilizes Fully Homomorphic Encryption(**FHE**), Zero Knowledge Proofs(**ZKP**), Blockchains and also describes a practical Interface to make this system globally usable by a wide variety of voters without trusting a single authority for election integrity. In the following, we will define an ideal voting system and gradually create better voting systems by adding cryptographic building blocks and finally we described the last Voting system which is Rayshomar.

# Introduction

Elections are among the fundamental mechanisms through which modern societies make collective decisions. As governments, organizations, and communities increasingly rely on digital infrastructure, the possibility of conducting elections electronically has become both an attractive opportunity and a significant research challenge. Unlike many other software systems, an electronic voting system must simultaneously satisfy a diverse set of democratic, cryptographic, and engineering requirements, including privacy, correctness, verifiability, transparency, and resilience against malicious participants. These requirements often complement one another, but in many cases they also introduce difficult trade-offs that have motivated decades of research across cryptographic voting, verifiability, receipt-freeness, and coercion resistance [1]–[5].

This work presents **Rayshomar**, an electronic voting system developed from first principles. Rather than beginning with a fixed protocol, Rayshomar is constructed incrementally upon a formal model of elections and a systematic analysis of the security properties expected from modern electronic voting systems. By combining established cryptographic primitives with a modular system architecture, the resulting design aims to provide a practical, extensible, and academically grounded foundation for secure online elections.

The remainder of this work is organized as follows.

Chapter 2 establishes the theoretical foundation of the proposed model. We first introduce the notation and terminology used throughout this work and define a mathematical model for an election and its participants. Building upon this model, we formalize the fundamental properties that characterize a secure and trustworthy voting system. Finally, we discuss several inherent tensions and trade-offs among these properties, illustrating why no practical voting system can satisfy every desirable property simultaneously without compromise.

Chapter 3 introduces the cryptographic and distributed building blocks from which the proposed voting system is constructed. Rather than presenting the final design immediately, the system is developed incrementally. After each building block is introduced, we construct a progressively more capable "dummy" voting system and evaluate which of the previously defined properties are satisfied, which remain unresolved, and whether any newly introduced mechanism weakens properties achieved by earlier designs.

The building blocks discussed in this chapter are:

- **Blockchain.** First, we investigate the use of blockchain technology as a distributed, transparent, and tamper-resistant public bulletin board for storing election data and cryptographic proofs.
    
- **Homomorphic Encryption.** We introduce homomorphic encryption and demonstrate how computations can be performed directly on encrypted ballots such that decrypting the resulting ciphertext produces the same outcome as computing over the original plaintext ballots. This enables the tally of votes to be computed without revealing individual ballots, while allowing us to analyze which election properties are satisfied and which remain unaddressed.
    
- **Zero-Knowledge Proofs.** We present zero-knowledge proofs as a mechanism for proving the correctness of a statement without revealing any information beyond its validity. These proofs are employed to demonstrate the validity of encrypted ballots and the correctness of partial decryptions, all without exposing ballot contents or secret cryptographic keys.
    
- **Multi-Party Computation.** We discuss threshold cryptography and multi-party computation as mechanisms for distributing trust among multiple authorities. By decentralizing the decryption process, the system becomes more resilient against authority compromise while improving fault tolerance and auditability.

By the beginning of Chapter 4, the incremental development of Chapter 3 has produced a functional cryptographic voting model. This chapter presents the complete **Rayshomar** architecture by integrating all previously introduced building blocks, together with several additional techniques that bind them into a unified protocol. We examine how the resulting system satisfies the previously defined election properties and identify those that remain only partially addressed, particularly broader transparency and system-level properties.

Chapter 6 discusses the contribution of this work and remaining limitations of the proposed system, analyzes properties that cannot yet be fully satisfied, and examines the trade-offs that led to these shortcomings. We also highlight several open research challenges and discuss potential directions for future improvements.

The following chapter lays the theoretical foundation upon which the remainder of this work is built by introducing the mathematical model of an election, establishing the notation used throughout the thesis, and defining the fundamental properties that guide the design, analysis, and implementation of Rayshomar.

# System Model and Notations 

In this Chapter We Define notations of an voting system model, then we describe the model using the Notations and at last we define the properties of this model.

So lets think about this for a second, what is an election and why it exist?
Election is: A process of converting a society (or sub-society) decision on selecting a single entity(s)(human or idea). or by oxford definition:"a formal and organized choice by vote of a person for a political office or other position.". 

Let's define our model of a voting system with its notations
## Model and Notations

Note that Notations described in this part are elementary and we postpone introducing the remaining in the following Chapters.

for each Notation we first introduce it, then explain it briefly and at last we specify the interchangeable names we use for that notation:


**Voter** 
$$ V_{i} $$
The i-th eligible voter.
Alt. Names: Elector, Eligible Voter, Registered Voter

**Voters Set**
$$
\mathcal{V} = \{V_{1}, V_{2}, \ldots,V_{N}\}
$$

**Candidate**
$$
C_{j}
$$
The j-th Candidate.
Alt. Names: Option, Choice

**Candidates Set**
$$
\mathcal{C} = \{C_{1},C_{2},\ldots,C_{J} \}
$$

**Authority**
$$
A_{k}
$$
is the k-th Election Authority. This Entity is Involved in Key Gen, Decryption and Management of Election in general.
Alt. Names: Organizer, Trustee, Election Official

**Authorities Set**
$$
\mathcal{A} = \{A_{1}, A_{2}, \ldots,A_{K}\}
$$

> [!NOTE] Current design
> The paper's authority combines three roles that Rayshomar-Core keeps apart ([overview §6](overview.md#6-actors-and-roles)):
> - the **organizer**, acting through an Interface, sets the parameters $\mathcal{P}$, decides who is eligible and requests the transitions of the election;
> - the **authorities** $A_1, \dots, A_K$ only protect the key: they take part in key generation and decryption, and approve $\mathcal{P}$ and the verifiers before any key exists ([BA-21](adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters));
> - **Core-API** is one more key holder. There are therefore $n = K + 1$ key holders, of whom any $t \ge 2$ can decrypt and fewer cannot.
>
> A fourth role has no counterpart in the paper: the **tally verifiers**, at least $q \ge 2$ parties approved by the authorities, who re-check the count before decryption may start (see the tally process below).


**Ballot**
$$
\mathbf{v_{i}} = (v_{i,1},v_{i,2},\ldots,v_{i,J})
$$
Where each $v_{i,j}$ is The Choice of the $V_{i}$ for $C_{j}$ and $\mathbf{v_{i}} \in \mathbf{Ω}$.
Alt. Names: Vote

**Valid Ballot Space**
$$
\mathbf{Ω}
$$
Is the Space of All Valid Ballots. This Space is Defined per election by its authorities.

**Parameters of Election**
$$
\mathcal{P}
$$
The set of all parameters of an election e.g. duration, Rules and etc.

**Election**
$$
\mathcal{E}
$$
is an election instance containing $\mathcal{V, C, A}$ and $\mathcal{P}$

> [!NOTE] Current design
> - **Ballot and encoding.** A ballot type turns $\mathbf{v}_i$ into the entries the voter encrypts. One entry per candidate is the simplest case; ranked ballots use a matrix, and some types add entries ([ballot types](protocols/ballot-types.md)).
> - **Valid ballot space.** $\Omega$ is given by the ballot type and its parameters through a validity predicate, and may depend on the voter's weight $w$: $\Omega_{w} = \{\mathbf{v} : \mathrm{Valid}(\text{params}, w, \mathrm{encode}(\mathbf{v})) = 1\}$.
> - **Parameters.** Besides $\mathcal{A}$, $\mathcal{V}$, $\mathcal{C}$, $\Omega$, the voting window and $\lambda$, $\mathcal{P}$ fixes the threshold $t$, the verifiers and $q$, the minimum number of counted ballots, the re-voting policy, a cap on ballots per voter and a deadline for every step after voting ([overview §8.2](overview.md#82-ready)). It is recorded on $\mathbf{BB}$ once and never changes.
> - **Election and attempts.** An election $\mathcal{E}$ can be run more than once. Each run, an *attempt*, has its own $\mathbf{BB}$, keys and ballots, because nothing on a blockchain can be deleted ([BA-15](adr/Base_Architecture.md#ba-15-election-attempts-and-transitions)).
> - **Voters.** Concretely, $\mathcal{V}$ is the set of credentials committed in the eligibility tree when registration closes. A voter is pseudonymous on chain ([eligibility](protocols/eligibility.md)).


**Voting System**
$$
\mathcal{S}
$$
A voting system is a protocol that specifies the entities, cryptographic primitives, algorithms, and communication procedures required to conduct an election while satisfying a predefined set of security, privacy, and correctness properties [1], [5].

### Properties

The purpose of a voting system is not merely to collect and count ballots, but to ensure that the election satisfies a well-defined set of security and democratic requirements. Throughout this work, a voting system is evaluated according to the following properties.

- **Eligibility.** Only Eligible Voters Could Vote. 
- **Privacy.** The Content of a Vote Must remain Secret under any circumstances. 
- **Coercion-resistance.** There Should be a strategy the make the vote buying, ineffective [2]–[4]. 
- **Ballot Validity.** Every counted ballot must be a syntactically and semantically valid vote according to the election rules. 
- **Integrity.** The Content Of the Vote Could not be altered nor Tampered. 
- **Uniqueness.** Each Voter Must Cast Only one Vote in the final. 
- **Correctness.** Final Tally Must Match the Sum of the **Valid ballots**. 
- **Fairness.** Results Should not be revealed until the polls closed.  

- **Voter Verification.** Each Voter Should be Able to Verify that their Vote is Included in the Final tally [1], [5]. 
- **Universal Verification.** Anyone can verify that all counted ballots are valid and that the published tally was computed correctly [1], [5], [6]. 
- **Transparency.** Processes Should be Clear and observable by anyone. 
- **Audibility.** Anyone Should be able to detect error/fraud. 

- **Distributed Trust.** Trust Should be distributed between authorities [6]. 
- **Byzantine Resilience.** System Should be Resilient to the Malicious Authorities [7]. 
- **Neutrality.** Maintainer organization Should Remain Neutral and unbiased. 

- **Robustness.** System should be Resilient to External Attacks. 
- **Accountability.** System Should Address misbehavior caused by intentional/non intentional act of an entity with sufficient evidence. 
- **Availability.** System Should always be Available. 
- **Accessibility.** System Should be Accessible for All Voters. 
- **Generality.** System should be able to implement all the standard election rules. 
- **Cost-Effectiveness.** System should be Effective in the case of Costs. 

> [!NOTE] Current design
> **Who is responsible.** The paper does not say which part of $\mathcal{S}_R$ must deliver each property. In Rayshomar-Core ([security model §3](security-model.md#3-security-properties)):
>
> | Property | Responsible | In the security model |
> |---|---|---|
> | Eligibility | The Interface decides who; Core enforces it | S2 |
> | Privacy | Core, and the client a voter votes with, for that ballot | S1 |
> | Coercion-resistance | Core (protocol), the Interface (voter guidance) | S16, not provided |
> | Ballot Validity | Core | S4, S5 |
> | Integrity | Core and the chain | S6 |
> | Uniqueness | Core per credential; the Interface one credential per person | S3 |
> | Correctness | Core | S7 |
> | Fairness | Core | S13 |
> | Voter Verification | Core; the client shows the receipt | S6, S11 |
> | Universal Verification, Audibility | Core | S8 |
> | Transparency | Core | S9, principles P4 and P6 |
> | Distributed Trust, Byzantine Resilience | Core; the organizer chooses the authorities | S15 |
> | Accountability | Core | S14 |
> | Availability | Core, the Interface, the chain | S12 (liveness) |
> | Neutrality | Project governance | A goal, not a security property |
> | Robustness | Everyone | The threat model as a whole |
> | Accessibility | **The Interface**; Core contributes fee-free voting and device targets | A goal, not a security property |
> | Generality, Cost-Effectiveness | Core and the Interface | Goals, not security properties |
>
> Robustness, Accessibility, Neutrality, Generality and Cost-Effectiveness are therefore not security properties of Core ([BA-03](adr/Base_Architecture.md#ba-03-paper-properties-and-notation), [overview §1.1](overview.md#11-goals-beyond-security)). Robustness as defined here is the threat model as a whole; in [6], *robustness* means tolerating faulty authorities, which is Byzantine Resilience here.
>
> **Privacy is stronger here than in Rayshomar.** "Under any circumstances" includes *everlasting privacy*: secrecy even against someone who later obtains the keys or breaks the encryption. Rayshomar keeps ballots secret only while fewer than $t$ key holders collude, and its ballots stay public forever.
>
> **Properties the list leaves out.** The current design relies on eight more:
> - **Cast-as-intended.** The voter can check that $\mathbf{c}_i$ encrypts $\mathbf{v}_i$. Encryption runs on a device the voter cannot inspect, so a compromised client could encrypt another choice. With recorded-as-cast and counted-as-recorded, it makes up end-to-end verifiability [5]; Benaloh's challenge [1] is the classical way to achieve it. *Planned after v1.*
> - **Code integrity.** Participants can check that the code which handled their secrets is the published open-source code. Chapter 4 requires this of the Interface; as a property it can be weighed against the others. *Auditors can check it; voters in a browser cannot yet.*
> - **Data minimization.** The core of the system holds no personal data, so breaking into it reveals no identities. *Provided.*
> - **Rule compliance without disclosure.** An invalid ballot contributes nothing, and nobody learns that it was invalid; otherwise invalidity itself becomes a signal that a coercer can demand. *Provided.*
> - **Receipt-freeness.** The voter cannot prove how they voted [2]. It is weaker than coercion resistance and a precondition for it. *Not provided: a voter can keep the encryption randomness.*
> - **Everlasting privacy.** Ballots stay secret even after the keys or the encryption are broken. A public bulletin board keeps every ballot forever, so this matters more for Rayshomar than for systems that delete ballots. *Not provided.*
> - **Participation privacy.** Nobody learns who voted. Setting anonymity aside does not cover it: even with encrypted ballots, who voted, when and how often is visible on the board. *Pseudonymity only.*
> - **Eligibility verifiability.** Anyone can check that only eligible voters' credentials were admitted. Eligibility says who may vote; this says that anyone can confirm it. *Partly: the list is published, but its correctness rests on the registration channel.*


Note:
- When discussing a property we assume that any other property is satisfied.
- some of these properties are could not be satisfied fully. and when we say property A has improved, we mean the probability that an implementation of a voting system could satisfy this is higher.
- **anonymity** is not considered although it has been mentioned in many studies. Reasons for anonymity to being set aside is that it is usually used when ballots are not encrypted yet shuffled. In this way the necessity of anonymity is obvious. 

> [!NOTE] Current design
> Rayshomar is **pseudonymous**, not anonymous, on chain. Each ballot is linked to a credential: its content stays secret, but participation, timing and the number of re-votes per credential are public. Only the Interface and Core can link a credential to a person, and both erase that link after a retention period ([security model §5](security-model.md#5-limitations-and-non-goals)). This is the participation-privacy gap noted above.



At first glance, it seems impossible to have all these properties in a system. In Following Chapter we investigate Cryptographic primitives that each satisfy a subset of all properties of a voting system. Yet combining them doesn't simply give us the union of subsets of each. we investigate these and building up step by step a desired voting model.

# Cryptographic Tools 

## Blockchain(Secure Bulletin Board)

Bulletin Board is important and is mentioned many times in cryptographic voting systems as a public, append-only place to publish ballots, commitments, and proofs so that election evidence can be independently checked [1], [5], [6].

Blockchain is a system that using cryptographic primitives and distributed systems ideas, creates a distributed public ledger whose history is protected by a consensus protocol. Blockchain was first widely used as the backbone of Bitcoin [8]. Ethereum generalized this model to a programmable replicated state machine that can execute smart contracts [9]. 

Smart Contracts are programs that run on Ethereum and can be invoked by network participants [9]. With this technology, researchers have also implemented voting protocols as smart contracts, including privacy-preserving boardroom voting systems [10].

A blockchain can be used as one implementation of a public election bulletin board, provided that the chosen chain's consensus, finality, availability, and access assumptions match the election threat model; blockchain is not, by definition, equivalent to an ideal bulletin board [10]. Being more specific, an EVM-based blockchain or another blockchain capable of running programs (smart contracts) is suitable for the architecture considered here.

### Notation

**Bulletin Board**
$$
\mathbf{BB}
$$
Is a Smart Contract Containing all public information about an election $\mathcal{E}$.
###  $\mathcal{S_0}$ : First voting system

Well, how could one leverage smart contracts, this universally executable program that anyone could view its methods inputs and outputs, to Create a voting-systems? The basic program may look like this:
1. Has all the eligible Voters public keys(for authentication)
2. methods and data structures to Check ones ballot validity based on election rules and Save them.
3. methods and data structures to Calculate Tally, save it internally and could be viewed by anyone.
although a "good voting Smart Contract" Could be extended to multiple modules and many other functionalities as explored in blockchain-based voting work [10], but it basically could be shrink to the 3 objectives above.

So let's Build our first voting system on top of Blockchain, using a Smart-Contracts, We call it $\mathcal{S_{0}}$. In this Systems all voters have Ethereum Account(Key Pairs) and their Public Key is baked into the voting contract. Then Voters $\mathbf{V_{i}}$ Creates their ballot $\mathbf{v_{{i}}}$  and Call the save-ballot($\mathbf{v_{{i}}}$) using its Private-Key. then the Smart Contract would check whether if the public-key of the caller of save-ballot is in the eligible voters set nor not. if true, it saves the vote, if not reject the transaction fully.

After the election ends, the Tally is calculated reading every plaintext $\mathbf{v_{{i}}}$  and calculates the $\mathbf{v_{{tally}}}$. Then this tally, calculation process and all the individual ballots are visible to anyone in the network.   
 
As you could guess initially this system obviously has satisfy some properties defined in chapter 2, and completely ignore others. But before examining them, We add to our notations:

### Analysis of $\mathcal{S_{0}}$ 
#### Satisfied properties
**Eligibility:** It is obvious that if we have a set of eligible voters, PKs, then we could easily grant permission to them so they can save their vote and reject non-eligibles  to do so.
**Ballot Validity:** Validity of the Ballot is deterministically determined by Rules of election implemented in the Smart Contract.
**Integrity:** As one the most important Properties of blockchain which is it being tamper-proof, The Chances of ballots being tampered is low.
**uniqueness:** The Smart Contract could easily mitigate this by checking if eligible voter has already voted or not.
**Correctness:** assuming that the Smart Contract is implemented correctly, then Correctness of tally calculations are assured.
**voter verification:** every voter by inspecting their ballot, others ballots, Tally Process and tally results, could easily verify that their vote is included correctly in the tally.
**universal verification:** by Blockchains transparency, anyone could actually verify ballot validity and the correctness of the election.
**transparency:** Contract bytecode and state are public on-chain; source-level transparency additionally requires publishing and, where relevant, verifying the corresponding source code [9].
**auditablity:** Due to blockchain transparency, anyone could find misbehavior. 
**Distributed Trust & Byzantine Resilience:** The trust assumption is shifted to the blockchain consensus and its validator/miner set; the achieved resilience depends on the particular consensus protocol and its Byzantine/adversarial assumptions [7], [8].
**Accountability:** any misbehavior could be addressed with enough evidence due to transparency of blockchains.
**Availability:** Public blockchains are designed for replicated availability, but availability is not unconditional and depends on the network and consensus assumptions [8].
**Generality:** Any type of election Rule Could be implemented.
**Neutrality:** because the Source code of the smart contract are visible to any one on chain, Neutrality of the code could be Checked and change in the event of biased code.

> [!NOTE] Current design
> The chain's trust assumptions matter in practice. On a layer-2 chain, a sequencer orders transactions and sets timestamps within limits, and can delay a transaction up to the chain's forced-inclusion delay. Every deadline in Rayshomar is therefore longer than that delay, and key holders submit through routes they choose. On a permissioned chain, the operator can censor, reorder and skew time without recourse, so such elections are labelled as giving no guarantee against it ([BA-10](adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).


#### Somewhat satisfies properties
**Robustness:** Secure connections to Blockchain, Robust Smart Contract code is an ongoing process and couldn't be satisfied truly.
**Cost-effectiveness:** Transactions on  chain could be expensive and unbearable if code is not implemented efficiently.

#### Unsatisfied Properties:
**Privacy:** Privacy is Completely gone because of transparency of the blockchain.
**Coercion-Resistance:** Coercion is not resisted at all and there are many ways to coerce the results in the favor of coercers.
**Fairness:** The Result of the election could be calculated by anyone any time prior to ending of the election.
**Accessibility:**  Is a nightmare for non technical users, Tx payment for users is nightmare and the idea of paying for election individually is alien to many voters. working with blockchain without a suitable interface is arguably a hard task. 

Using a program-abled blockchain could solve most of our problems to reach a utopian-grade voting system but fails to deliver some of the most important properties like privacy, Coercion-Resistance and accessibility, which must not be undermined at all. The truth is Blockchain could not fix all of our problems in a single step. Yet it can be expected to act as a stepping stone for a stack of cryptographic based techniques and algorithms leveraged to reach the final desired system with Maximal subset of properties satisfied.

Setting accessibility aside until chapter 4, lets focus on the remaining unsatisfied properties and enhance $\mathcal{S_{0}}$ by fixing privacy, anonymity, Coercion-Resistance and fairness. Now we dive in to the Subject of Homomorphic Encryption.


## (Fully) Homomorphic Encryption(Core Ingredient)

The heart of the problem that we are trying to solve is, in a Transparent setup(blockchain) where ballots are recorded, tallied and stored transparently, how could we keep the ballot contents private and still be able to tally them correctly?

The answer is Homomorphic Encryption. HE is a property of a cryptosystem that allows calculations (e.g. tallying or simply taking the sum) to be performed directly on encrypted data rather than the plaintext data, where decryption of the result of the calculations on encrypted data (or ciphertext) is equal to the corresponding calculations on the plaintext of those encrypted data [11].

more formally if $\mathbf{P}$ is the plaintext space and $\star$ (could be sum or multiplication) is the operation between plaintexts $p_{1}$ and $p_{2}$ from $\mathbf{P}$ and $c_{1}$ and $c_{2}$ are the encryptions of  $p_{1}$ and $p_{2}$ respectively, and $\circ$ (again could be summation of multiplication) is the operation between $c_{1}$ and $c_{2}$ and $Dec()$
is the decryption function, then:
$$
Dec(c_{1}∘c_{2})=m_{1}​⋆m_{2}​,
$$

The above formula is just simple notation to understand homomorphism in crypto-system better. we will use more precise notations and Algorithm definition later in this section but before that lets discuss a bit about HE, its history and current state in the academia and industry and its variations that are in our interest.

The idea of privacy homomorphisms was explicitly articulated in early work on computation over encrypted data [11]. Public-key cryptosystems such as RSA exhibit a multiplicative algebraic homomorphism [12], while Paillier provides an additive homomorphism [13]. Schemes that support only a restricted family of operations are commonly categorized as partially homomorphic, while later somewhat/leveled homomorphic schemes support richer but bounded-depth computation [15].

Finally in 2009, Gentry gave the first fully homomorphic encryption construction, showing how arbitrary circuits can in principle be evaluated over ciphertexts [14]. Later lattice-based constructions substantially improved the efficiency and assumptions of leveled FHE [15].

Many modern FHE constructions are lattice-based and are generally regarded as candidates for post-quantum security under lattice assumptions, rather than as unconditionally "quantum secure" [15], [16]. FHE also carries substantial computational and ciphertext-size overhead compared with simpler partially homomorphic schemes.
All above plus considering that using FHE any type of algorithm that could transformed into arithmetic circuit could be evaluated, Post Quantum FHE's are our desired type of homomorphic encryptions, and we explain why we did this decision when discussing what FHE could add to our voting system.

### Notation

**KeyGen**
$$
(pk,sk) \leftarrow KeyGen(1^{\lambda})
$$
This is KeyGen algorithm for our FHE cryptosystem, Where $pk$ and $sk$ are public key and secret key respectively and $\lambda$ is the security parameter.

**Encrypt**
$$
\mathbf{c_{i}} \leftarrow Encrypt(pk,\mathbf{v_{i}})
$$
Encryption algorithm that takes in a plain ballot and using $pk$ converts it to $\mathbf{c_{i}}$ which is the encrypted ballot (cipher vote).

**Tally**
if $\mathbf{BB}$ is the set of all recorded $\mathbf{c}$ in the Bulletin Board then
$$
\mathbf{c_{tally}} \leftarrow Tally(\mathbf{c_{i}}: \mathbf{c_{i}} \in \mathbf{BB})
$$
Tally the encrypted ballots according to election Rules.(this could be a simple summation over encrypted ballots most of the time)

**Decrypt**
$$
\mathbf{v_{tally}} \leftarrow Decrypt(sk,\mathbf{c_{tally}})
$$
Decrypts $\mathbf{c_{tally}}$ using Decrypt algorithm and secret key to get the $\mathbf{v_{tally}}$ which is the results.



### Voting System with FHE

previously we constructed $\mathcal{S_{0}}$ a simple voting system using only smart contracts on an EVM-based blockchain. Then we analyzed it against different properties that we defined in chapter 2 and noticed a lack of privacy-oriented properties. Now we construct $\mathcal{S_{1}}$ a voting system leveraging both Blockchain transparency and integrity properties and FHE's privacy.

We would like to keep many things that were in $\mathcal{S_{0}}$ and to add and and adjust a few things:
1. SaveVote function now save's cipher votes instead of plain ballots
2. Tally proccess now uses FHE improvised operation to calculate the tally based on election rules(which could be computed on-chain or off-chain)
3. sk holder should fetch the c_tally, decrypt it off-chain and post the results back to on-chain.

### Model analysis

now we have our new voting system $\mathcal{S_{1}}$ that benefits both Blockchain and FHE. but shockingly, two good thing sometimes result in a worse place! Lets analyze:

#### New Property that were satisfied
**Privacy:** It is trivial to understand that ballots are kept decrypted thus privacy is preserved.

#### Properties not satisfied
**Coercion-Resistance:** Encrypting ballots alone does not establish receipt-freeness or coercion resistance; these properties require stronger protocol-level guarantees and adversarial models [2]–[4].

not let's look what we have lost

**Ballot Validity:** No way to check ballot validity except violating privacy
**Universal Validity:** How could anyone verify that the saved ballots were valid
**auditability:** if someone rig the game how could we know?
**Distributed Trust:** secret key is in the hands of one authority. (Quality significantly lowered)
**Byzantine Resiliance:** secret key could be in the hands of bad authority. (Quality Lowered)
**Accountability:** we can do nothing in the event of a problem. (quality lowered)
**transparency:** this is somewhat ambiguous, the FHE code should be transparent. ( q lowered)
**Robustness:** Encryption/Decryption module + Key management are now the new attack vectors + rigging the ballot validity is easier than ever.

#### Honorable mentions
**Generality and Correctness** are preserved not because of blockchain but because FHE saved us. FHE could calculate any tally process without any problem.

Adding FHE to our voting system only gave us privacy but took many things from us. compared to $\mathcal{S_{0}}$ it seems that we are in no better place that we have been. and it all may seem hopeless and no matter what we have to obey this rule of never-full-satisfactory. 

But Still, there's hope. We'd like to hear that there is another magic like cryptographic invent that could give us back everything that we lost and also let us keep privacy. Something that could help us show a ballot is valid yet doesn't show us it content. Well, There is! The Magic is called Zero knowledge Proofs. 
 
## Zero Knowledge Proofs(Verified Computation)

Zero-Knowledge Proofs (ZKPs) are a foundational cryptographic technique in which a Prover can convince a Verifier that a statement is correct without revealing additional information beyond the validity of the statement, as formalized by Goldwasser, Micali, and Rackoff [17]. Modern ZK systems are also used in cryptocurrencies and blockchain systems.

To understand modern ZK systems, it is useful to begin with the complexity-theoretic view of proofs. In complexity theory, an NP language is a collection of statements for which a valid witness can be efficiently checked by a polynomial-time Verifier. For a true statement, there must exist a reasonably small witness that causes the Verifier to accept. For a false statement, no valid witness should exist. The important observation is that the Verifier does not necessarily need to solve the original problem; it only needs to efficiently verify the provided witness.

This gives us a simple Prover-Verifier model. An unbounded Prover finds a witness and sends it to a computationally bounded Verifier, who checks whether the witness proves the statement. For example, consider the claim that a number is the product of two prime numbers. The two primes can serve as the witness, and the Verifier can efficiently multiply them and compare the result with the claimed number.

The problem with this basic model is that the witness is revealed directly to the Verifier. Zero-knowledge aims to remove this requirement: the Prover should convince the Verifier that the statement is true without revealing the witness itself. This leads naturally to the concept of interactive proofs.

Interactive proofs were developed by introducing two important ideas. First, the Prover and Verifier interact through multiple rounds rather than simply exchanging a single witness. Second, the Verifier uses randomness. Because of this randomness, an interactive proof may occasionally make an error. The two fundamental properties are therefore **completeness** and **soundness**.

Completeness means that an honest Prover should convince the Verifier when the statement is true, except with a very small probability of failure. Soundness means that when the statement is false, even a cheating Prover should only have a very small probability of convincing the Verifier. The class of problems having interactive proofs is called IP. A major result in complexity theory established that IP is equal to PSPACE [18], showing that interaction and randomness make verification considerably more powerful than the basic NP witness-verification model.

The next question is how to formally express zero-knowledge within interactive proofs. The key concept is the **simulator**. A protocol is zero-knowledge if, for every potentially dishonest Verifier, there exists a probabilistic polynomial-time simulator that can produce a simulated view that is computationally indistinguishable from the Verifier's real view of the interaction.

The Verifier's view includes everything it observes during the protocol: messages, challenges, responses, and its own randomness. The simulator does not possess the secret witness, yet it must produce something that looks like the real interaction. If the Verifier cannot distinguish the simulated interaction from the real one, then the real interaction did not provide useful information about the witness. Therefore, a zero-knowledge interactive protocol combines three properties: completeness, soundness, and zero-knowledge.

Another important concept is the **Proof of Knowledge (PoK)**. A normal proof establishes that a statement is true, while a Proof of Knowledge additionally establishes that the Prover actually possesses a valid witness. This distinction is important because soundness alone only prevents false statements from being accepted with significant probability. A Proof of Knowledge instead guarantees knowledge of a witness, commonly formalized through an extractor that can obtain a valid witness from a sufficiently successful Prover.

Although interactive zero-knowledge protocols provide a strong theoretical foundation, several practical problems must be solved before they can be widely used in industry.

The first problem is the distinction between **proofs and arguments**. In a theoretical proof system, soundness is expected to hold even against a computationally unbounded Prover. Practical cryptographic constructions, however, normally depend on computational hardness assumptions, such as the difficulty of factoring or solving problems related to LWE. A computationally unbounded adversary could theoretically solve these problems. Therefore, practical systems usually assume that adversaries are computationally bounded. Such systems are called **argument systems** rather than proof systems. An **Argument of Knowledge (AoK)** consequently provides computationally bounded soundness while also establishing knowledge of a witness. In practice, the terms proof and argument are often used interchangeably, but the distinction is important theoretically.

The second problem is **interaction**. Multiple rounds of communication create additional infrastructure, latency, and implementation complexity. The **Fiat-Shamir transformation** provides a way to remove interaction for suitable public-coin protocols by deriving the verifier challenge from a hash of the transcript; its common security analysis models the hash function as a random oracle [19]. In a typical interactive protocol, the Prover first sends a commitment, the Verifier generates a random challenge, and the Prover responds. Fiat-Shamir replaces the Verifier's random challenge with a hash of the preceding protocol messages. The Prover can therefore calculate the challenge independently and produce a single non-interactive argument.

The third problem is **succinctness**. A practical ZK system should produce a very small proof compared with the computation or witness being proved. Ideally, the proof should have logarithmic or even constant size, while verification should remain efficient and substantially cheaper than executing the entire computation. Succinctness is what makes ZK systems particularly useful for applications such as blockchains.

Combining these ideas leads to **ZK-SNARKs**, or Zero-Knowledge Succinct Non-interactive Arguments of Knowledge. A ZK-SNARK combines zero-knowledge, succinctness, non-interactiveness, and an argument of knowledge into one system; pairing-based constructions such as Groth16 demonstrate very short proofs and efficient verification [20].

A common approach to constructing ZK-SNARKs is **arithmetization**. Instead of asking the Verifier to execute an entire computation, the computation is represented as an arithmetic circuit or another constraint system. These constraints are then transformed into polynomial relationships. The Prover can subsequently demonstrate that the required polynomial relationships hold without revealing the complete computation or its private witness.

Once a computation has been represented by polynomials, another problem appears: the Prover needs to commit to those polynomials without sending the entire polynomials to the Verifier. The Verifier must also be able to check claims about polynomial evaluations efficiently. This is the role of **polynomial commitment schemes**. They allow a Prover to commit to a polynomial and later prove that the polynomial has a particular value at a particular point without revealing the entire polynomial; KZG introduced constant-size polynomial commitments with constant-size evaluation proofs [21].


**PLONK** is a ZK-SNARK construction that provides a general constraint system for representing and proving computations. It uses polynomial relationships to express the correctness of the computation. The Prover constructs polynomial representations of the computation's wires and constraints, then produces a proof that these relationships are satisfied. PLONK is designed to be general-purpose and uses a universal, updateable structured reference string for bounded circuit sizes [22].

**KZG (Kate-Zaverucha-Goldberg)** is a polynomial commitment scheme. At a high level, the Prover commits to a polynomial using cryptographic group operations and a structured reference string. Later, the Prover can provide a short proof that the committed polynomial evaluates to a particular value at a chosen point. The Verifier can check this claim using a small number of pairing-based operations without receiving the entire polynomial.

The important relationship is that **PLONK handles the computational constraints and proving logic, while KZG handles commitments to the polynomials and succinct proofs of their evaluations**. PLONK therefore turns a computation into polynomial relations that need to be proven, while KZG provides the cryptographic mechanism for committing to those polynomials and efficiently verifying evaluations.

Together, these components form a common **PLONK-KZG** instantiation: PLONK supplies the arithmetization and permutation argument [22], while KZG supplies polynomial commitments and succinct evaluation proofs [21].

Note that Modern Day SNARK systems uses an general protocol to prove problems and there also exist compilers to reduce a program into this protocols, so the burden are off of our shoulders. Before designing our new voting systems and analyzing it, lets update our Notations.
### Notation
**KeyGen**
$$
(pk,sk,vk) \leftarrow KeyGen(1^{\lambda})
$$
where $vk$ is the verification key is used for verification purposes. there also exist different type of $vk$ throughout the election but here for the sake of simplicity of only use a simple $vk$ to denote them all.

We could have a $Prove$ algorithm but instead we bake it into the $Encrypt$ Algorithm for simplicity.
**Encrypt**
$$
(\pi_{i},\mathbf{c_{i}}) \leftarrow Encrypt(pk,\mathbf{v_{i}})
$$
$Encrypt$ algorithms now also returns $\pi_{i}$ which is the proof that $\mathbf{c_{i}}$ is indeed calculated by the $Encrypt$ algorithm with public input $pk$ and $\mathbf{v_{i}} \in \mathbf{Ω}$ without "Leaking" any information about $\mathbf{v_{i}}$ contents beyond the fact that it is in valid ballot space.
**VerifyBallot** 
$$
\{1,0\} \leftarrow VerifyBallot(vk,pk,\mathbf{c_{i}},\pi_{i}) 
$$
$VerifyBallot$ simply verifies proof and output 1 if true and 0 if verification fails.
**Decrypt**
$$
(\pi_{tally},\mathbf{v_{tally}}) \leftarrow Decrypt(sk,\mathbf{c_{tally}})
$$
$Decrypt$ now generates the proof $\pi_{tally}$ that $\mathbf{v_{tally}}$ is the output of $Decrypt$ with public input $\mathbf{c_{tally}}$ and the private input $sk$ without Revealing any information about $sk$.
**VerifyTally**
$$
\{1,0\} \leftarrow VerifyDecrypt(vk,pk,\mathbf{c_{tally}},\mathbf{v_{tally}},\pi_{tally}) 
$$
$VerifyTally$ verifies the correctness of tally decryption and outputs one if true and 0 if otherwise.

> [!NOTE] Current design
> Rayshomar's ballot proof is narrower than $\pi_i$ here. TFHE's proof of knowledge shows that $\mathbf{c}_i$ is a well-formed encryption whose entries lie in their declared ranges, bound to this election and this voter. It does not show $\mathbf{v}_i \in \Omega$: no available proof system covers TFHE encryption together with arbitrary ballot rules ([BA-04](adr/Base_Architecture.md#ba-04-homomorphic-sanitization)).
>
> Membership in $\Omega$ is enforced instead by **homomorphic sanitization**. An encrypted validity bit is computed from $\mathbf{c}_i$ and multiplied into it, so an invalid ballot adds zero to the tally, and nobody, the voter included, learns that it was invalid. Ballot Validity therefore holds for the count, and clients must validate before encrypting so that honest mistakes are caught ([ballot types](protocols/ballot-types.md)).
>
> The design docs write the decryption proof as $\pi_k^{\text{dec}}$, to keep it apart from the ballot proof $\pi_i$.

### $\mathcal{S_{1}}$ with ZK-SNARK 

We Create  $\mathcal{S_{2}}$  by plugging ZKP in $\mathcal{S_{1}}$. An only few changes are made to the prior voting system:
1. Now voters post $\pi_{i}$ to the blockchain too alongside the encrypted ballot.
2. now this $VerifyBallot$ is also implemented on the Smart Contract too and in the saving process of the encrypted ballot, its validity is checked via its proof.
3. Anyone else could also verify every encrypted ballot's validity with its associated proof.
4. Authority Holding the $sk$, also post $\pi_{tally}$ to BB alongside the $\mathbf{v_{tally}}$ 
5. anyone else could verify the correctness of the decryption and check its validity.

> [!NOTE] Current design
> Rayshomar does not verify ballot proofs on chain: verifying TFHE proofs, sanitizing and combining partial decryptions in a smart contract would cost far too much. Core-API verifies each proof off chain and records on the board a final status that never changes. Before any decryption, at least $q \ge 2$ independent verifiers approved by the authorities re-verify every ballot that can affect the count, recompute the tally and attest it on the board ([BA-22](adr/Base_Architecture.md#ba-22-tally-attestations)).
>
> Verification is thus **attested rather than enforced**. Correctness rests on the $q$ verifiers not all colluding with Core-API, and a false attestation is found only after decryption, although anyone can still recompute everything from public data. Succinct on-chain verification, for example a zero-knowledge proof that a batch of ballot proofs verifies, is a research item ([BA-03](adr/Base_Architecture.md#ba-03-paper-properties-and-notation)).


We successfully integrated zk-SNARKs to empower our voting system. With this, ballot validity is satisfied! but Let's Analyze this system properties.

### System analysis
#### Positive changes
**Ballot Validity:** validity of each ballot could be successfully checked universally.
**Universal Validity:** universal validity is satisfied fully because anyone could verify the correctness of decryption and the ballot validity
**auditability & accountability:** If a voter tries to Post an invalid ballot or the $sk$ holding authority is dishonest with result and post the incorrect result, they couldn't generate a valid proof of their dishonesty. this dishonesty could be detected globally with enough evidence to do the expected reaction.

#### Negative changes
**Transparency:** The code for FHE and ZKP could be viewed by anyone.
**Accessebility** : Was a nightmare for voters and got worse with the idea of ZKP emerged.
**Robustness:** ZKP added a new attack vector to the system

#### What remains
Other properties state is preserved and ZKP did not affected them.But here's 3 properties that we want to fix in the next section.
**Coercion-Resistance:** ZKP couldn't help much with Coercion prevention.
**Distributed Trust:** Still the $sk$ is in the hands of one person and the Trust is not distributed
**Byzantine fault tolerance:** a malicious authority could decrypt each encrypted ballot using $sk$ and view its content thus violating Privacy property of election.

Wow. What a milestone we achieved til now! we managed to add the ballot validity and verification related properties while preserving privacy! but one last problem remains that could be fixed with another cryptographic building block. how to prevent a single authority to decrypt voters encrypted ballot and violating privacy or lower the quality of coercion-resistance further?

the answer is spiting the $sk$ and give into the hands of multiple authorities, we do this with Multi-Party Computation techniques called Key Sharing.

## Multi-Party Computation(Key Sharing)
There are several ways to distribute decryption power between entities in an FHE setting. Classical threshold cryptography builds on secret-sharing ideas such as Shamir secret sharing [24]. Threshold FHE can use jointly generated/shared secret-key material so that a threshold of parties cooperatively decrypts; such constructions have been studied explicitly in the FHE literature [26], and more recent work such as Noah's Ark develops efficient threshold decryption techniques for LWE/TFHE-style schemes [28].

Another method is called Multi-Key FHE, where parties can generate distinct key pairs and ciphertexts under different keys can participate in a joint homomorphic computation; López-Alt, Tromer, and Vaikuntanathan introduced a multi-key FHE construction for on-the-fly multiparty computation [25]. Exact key aggregation and decryption participation requirements depend on the chosen MK-FHE scheme.

Threshold and multiparty FHE with joint/distributed key-generation and cooperative decryption have in fact been realized in prior work [26], [27]. Rayshomar nevertheless focuses on an MK-FHE-style organization in the remainder of this design because that is the trust model adopted here.

> [!NOTE] Current design
> Rayshomar-Core uses **threshold** key generation and decryption, not multi-key FHE. The $n$ key holders, the authorities and Core-API, jointly generate one encryption key EK (the paper's $\mathbf{PK}$), the evaluation key and the reference string for the proofs. Each keeps only a share $\mathrm{DSK}_k$ of the decryption key, which never exists as a whole. Any $t$ of them can decrypt and fewer cannot, with $t \ge 2$, and Core-API holds exactly one share ([BA-06](adr/Base_Architecture.md#ba-06-threshold-key-backend), [BA-07](adr/Base_Architecture.md#ba-07-core-api-key-share)).
>
> This removes the weakness listed among the remaining challenges: up to $n - t$ key holders may be absent at decryption. Key generation, however, still needs every key holder, and a dropout ends the attempt ([BA-27](adr/Base_Architecture.md#ba-27-accepted-v1-limitations)). The concrete threshold protocol is still to be chosen ([key generation](protocols/key-generation.md)).
>
> In the design docs, a partial decryption is $\delta_k$ with proof $\pi_k^{\text{dec}}$, and a key holder's public verification data is $\mathrm{VK}_k$.


### Notation
**KeyGen**
$$
(\mathbf{PK},vk,sk_{A_{1}},sk_{A_{2}},\dots,sk_{A_{K}}) \leftarrow KeyGen(1^{\lambda})
$$
$KeyGen$  now creates $sk$ for each Authority $A_k$ secretly
**PartialDecrypt**
$$
(\delta_{k},\pi_{k}) \leftarrow PartialDecrypt(c_{tally},sk_{A_{k}})
 $$
**VerifyPartialDecrypt**
$$
\{1,0\} \leftarrow VerifyPartialDecrypt(vk,\pi_{{k}},\delta_{k},\mathbf{c_{tally}})
$$

**Combine**
$$
\mathbf{v_{tally}} \leftarrow Combine(\delta_{k}:\delta \in \mathbf{BB})
$$

### $\mathcal{S_{3}}$ : a somewhat complete system
Utilizing MK-FHE helps us to reach a more complete voting system. we use MK-FHE in our system with this adjustments:
1. KeyGen algorithm is now run simultaneously by all authorities $A_k$ and each authority Post their public key 
2. $\mathbf{PK}$ is now created by bundling all submitted public keys. and voters use it to encrypt their votes.
3. $\mathbf{c_{tally}}$ decryption process now needs all authorities participation. and each authority post their $\mathbf{v_{part,k}}$ .
4. Decryption by each authority could be checked by verifying its proof of decryption.
5. finally all parts are aggregated and the results are shown

now lets analyze it.

### Analyze
#### Positive Changes
**Distributed Trust:** With Distributing the $sk$ between authorities we successfully enhanced the Distributed Trust property.
**Byzantine Resiliance:** The Resiliance to the malicious insiders is significantly increased, as if all authorities are needed to decrypt a single ballot which is unlikely. but still a major problem exist; if one authority Refrain to participate in the Decryption of the tally, all the effort is lost.

#### Negative Changes
**Accessebility:** we are now in an even worse scenario than before, now authorities have to deal with decryption, Key management and proving too.
**Robustness**: to all that complexity, adding a new attack surface lower the Robustness of the entire system.



## What remains 

Until now, We Created a voting systems, analyzed it and then try to upgrade it using various things. until we reached $\mathcal{S_3}$ . Lets Check what properties are left unsatisfied or in a bad condition:

**Coercion-Resistance:** Is Still not satisfied fully. as we adopted FHE to our system the quality of this property enhanced significantly, but still coercion is possible.

**Byzantine-Resiliance:** It is enhanced by using MK-FHE but still a single authority could refuse to participate in Decryption and throw all the results in to the black hole.

**Accessibility:** From the beginning, Accessibility kept getting worse and worse as the new technologies and step kept piling up. working with this system even for a voter or authority with technology is hard and strange. 

**Robustness:** Like Accessibility, as we added new building blocks, attack vectors kept getting wider and wider, from backdoor implementations in encryption functions to Leaking Keys to attackers. Keeping this systems got harder and harder.

**Transparency:** From the beginning, the system part should have been transparent so that everyone could see the processes of the system.

**Accountablity:**  Evidence that someone is misbehaving is our there, but there are many ways to cripple the system. what are they and how could be mitigated?

**Cost-Effectiveness:** The cost of saving cipher votes, homomorphic operations and zk verification is definitely something to fix.

After all this now we are ready to introduce Rayshomar, an practically ideal voting system that tries to solve this remaining problems.

# Rayshomar: Gluing Everything Together

Until now, we gradually developed a voting system, adding a new building block at each step. and yet we dare to add a few details to Reach the final desired system. Rayshomar Voting System denoted by $\mathcal{S_R}$ is a complex system, and this complexity is due to inherit difficulty of putting many (intuitively) opposite properties into a single system. this type of complexity could be found everywhere, like operating systems, databases, AI models and even the technologies that we used themselves like blockchain or ZKP are arguable complex systems each having many modules and different behavior. So what made all this technologies widely adopted despite being complex?

A good Interface that encapsulate all these complexity is the answer and it is what made stacking these technologies upon each other possible to gain even more complex systems and ecosystems. The Accessibility Property is actually highlighting this notion of good interface. Voters, Authorities, System maintainers and generally anyone in this process of election must be able to interact to the system via a nice, practical and intuitive interface. Thus one thing that $\mathcal{S_R}$ must provide as a complex system is a "good" interface.

Another key property is Transparency, The processes of a voting system, i.e. cryptographic implementations, should be open-source. In addition to that, there must be a way to show that the program that is being used to Encrypt a ballot is actually Derived/compiled from the open-source code. $\mathcal{S_R}$ core cryptographic functions should be open-source.

But Full transparency might hurt robustness of the system. as if a set of security vulnerabilities could be abused by adversaries to hurt the whole system. but there are many critical softwares out there that are open source that are proven to be reliable and also propitiatory softwares exist that had serious vulnerabilities throughout time. then the question that comes in mind is: what are the key factors in the robustness of a software? briefly we could name a few: 
1. good choice of underlying technologies and tools e.g. choosing the right programming language based on its security features, its ecosystem and choosing the reliable and up-to-date libraries.
2. The Leadership with clear visions and a set of standard rules to streamline the process of developing a secure and reliable software.
3. ...
but having all this in open-source setup bring up the question that, who should Lead this?

Lastly, a voting system itself do provide election participant enough information to detect and prevent many types of misbehaviours with evidence. but it doesn't operational have entities to respond to juridical problems, it couldn't convince an angry loser candidate that the system is not "rigged". and also many governments wants legal or Real person to answer and adjust the voting system to the current law of the state. 

The final conclusion is, the $\mathcal{S_R}$ should be split into to parts:
1. The Core: Core is an open source module that contains all cryptographic implementations, Key Management procedures, Blockchain management, standard API, databases and other technologies that ensure the software is robust, reliable and scalable.
2. The Interface: Actually an organization that is provides and nice interface between the users and the core. This organization could be a private company, government owned project or donation based foundation. 
Let's clear a few things. There is only one Core for $\mathcal{S_R}$ but there may exist many Interfaces. In principle, an eligible voter could vote directly by Core or any Interface that exist globally as they wishes. Interfaces should obey some measures to be allowed as an valid interfaces. more on that later.

> [!NOTE] Current design
> The split is kept, with a dependency rule: the Interface adapts to Core, never the reverse ([overview §2](overview.md#2-what-is-rayshomar-core)). Core defines the protocol and the APIs, and any client may use them, the open-source command-line client included.
> - **Measures for Interfaces.** Core publishes the obligations every client must meet ([client obligations](protocols/client-obligations.md)) and an open conformance suite whose results clients publish; it does not certify clients. An election may also restrict which web origins can sign with passkeys, with the authorities' approval ([BA-26](adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).
> - **Voting through any Interface** holds only in part. A passkey, the most convenient credential, works only on the domain that created it, and a credential cannot be replaced once registration closes. A voter who wants other clients to stay open registers a command-line key or a wallet instead.
> - **Who leads Core** is open. Code integrity rests on a release manifest signed by the maintainers; whether one signer must be independent of the operator is undecided ([BA-24](adr/Base_Architecture.md#ba-24-signed-release-manifest), [BA-03](adr/Base_Architecture.md#ba-03-paper-properties-and-notation)).
> - **Legal accountability** stays with the Interface and the organizer. Core supplies the evidence: every result can be re-verified from public data with open tools, and every on-chain action is signed by a named party.


As you recall, voter-coercion hasn't been improved to a confidence level til now. there are a few cures for this. At the Core level the concept of Revoting could be easily integrated. Revoting suggests that we should allow voters to resubmit a new vote but only count their last ballot which makes their previous ballots obsolete. With this, Voters which were earlier, victims of Coercion, could now cast their intended vote.

Problems with this still exist because a Coercer could check if any new ballots has been submitted by the voter they coerced or not, which may have consequences for the voter. Interface measures can reduce accidental disclosure, but measures such as discouraging screen sharing do not by themselves establish cryptographic receipt-freeness or coercion resistance [2]–[4].

> [!NOTE] Current design
> Re-voting is a per-election choice: either one ballot per voter, or the last valid ballot counts ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). Every ballot is linked to its credential on the board, so re-votes are publicly visible, and a coercer who holds the voter's key can simply vote last. Re-voting therefore protects only against a coercer who neither learns nor keeps the credential ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)). The number of ballots per credential is also capped, so one voter cannot flood the board ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)).


Connection to blockchain and paying the transaction costs should be addresses too. because it is hard for many voters with the lack of technical knowledge to send their vote this way. By adopting the "Programmable account" notion existing in many evm-based blockchains we could lift this heavy bar of paying for Tx from the voters and put it on the voting system instead. Reliable connection to blockchain must be provided by using secure Node-as-a-Services and also the Interface must provide a way for voters to cast their ballot using their own costume NaaS service. 

> [!NOTE] Current design
> The programmable accounts are ERC-4337 contracts, the paper's helper accounts $\mathbf{HA}$: a shared smart account (SAC) accepts a voter's operation if it carries a valid signature and a proof that the voter's credential is in the eligibility tree, and a paymaster (PSC) pays the fees within the election's budget. A deployer contract (DSC), controlled by a multisig, deploys them and funds the paymaster ([contracts](../contracts/Design.md)). Voters with their own wallet may instead pay and submit themselves.
>
> Core-API relays sponsored ballots and signs a receipt for each one it takes, so a dropped ballot is evidence against it ([BA-26](adr/Base_Architecture.md#ba-26-client-obligations-and-portability)). Clients should let voters use their own node provider ([BA-26](adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).


## Seeing the whole picture. How does $\mathcal{S_R}$ work?

$\mathcal{S_R}$ has multiple phases. Throughout this process we review many notations that we used earlier and may even refine them a bit.

### Election Initialization

Before the Election starts, Authorities $A_k$, set the Parameters $\mathcal{P}$ of the election $\mathcal{E}$. we remind that,
$\mathcal{P} = (\mathcal{A},\mathcal{V},\mathcal{C},\mathbf{\Omega},startTime,endTime, \lambda)$ where $\mathcal{A}$ and $\mathcal{C}$ are the sets of Authorities $A_k$, Voters $V_i$ and Candidates $C_j$ respectively and $\mathbf{\Omega}$ is the set of all valid ballots $\mathbf{v_i}$ derived from the $\mathsf{Rules}$ of the election. also $startTime$ and $endTime$ specify the interval which the voters could cast their ballots and the decryption of the Tally $\mathbf{c_tally}$ must be done after the $endTime$. $\lambda$ is the security parameter.

Then the Bulletin Board $\mathbf{BB}$ Smart Contract (or a program running on blockchain) gets deployed with the previously set $\mathcal{P}$ to the destined blockchain. Also Smart Contracts which makes voting easier for voters called Helper Accounts $\mathbf{HA}$ Smart Contracts gets deployed to the blockchain to with respect to $\mathcal{P}$. 

Now it's the time for Authorities to collectively create the Public Key or Encryption Key of the election $\mathcal{E}$. Each Authority $A_k$ runs the $(pk_{k},sk_{k},vp_{k}) \leftarrow KeyGen(1^{\lambda})$ algorithm and save their secret key $sk_k$ in their device and Post the public key $pk_k$ and verification parameters $vp_k$ to $\mathbf{BB}$. 

Once Each $pk_k$ is posted to blockchain, then the $\mathbf{BB}$ concatenates them into a single Public Key $\mathbf{PK} = (pk_{1},pk_{2},\dots, pk_{K})$ and save it in itself. Also using all the $vp_k$s, the final verification key $vk$ is then derived and saved, ready to be used to Create zkp proofs and Verify them.

Note that all the processes above should be done before the $startTime$.

> [!NOTE] Current design
> Initialization differs in four ways ([overview §8.3](overview.md#83-starting)):
> - **Who sets $\mathcal{P}$.** The organizer sets the parameters through an Interface. Each authority then reviews them in its own key-holder program and signs its approval of $\mathcal{P}$, the key holders and the verifiers before any key exists; one refusal ends the attempt ([BA-21](adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)).
> - **Eligibility.** Voters register a credential, a signing key or a wallet address, before the election starts. When registration closes, the credentials are committed in a Merkle tree whose root is stored on $\mathbf{BB}$, and the list is published so that anyone can check it ([eligibility](protocols/eligibility.md)).
> - **Keys.** The authorities and Core-API run a threshold key generation through $\mathbf{BB}$ (see the note on multi-party computation). It produces the encryption key, the evaluation key needed to compute on ciphertexts, and the reference string for the ballot proofs, whose secret randomness no single party learns. The requirement of a distributed setup is thus met.
> - **Code.** $\mathbf{BB}$ also records the hashes of the client code approved for the election, taken from a signed release manifest of reproducible builds ([BA-24](adr/Base_Architecture.md#ba-24-signed-release-manifest)).



### Voting process 

Voter $V_i$ now creates it's ballot $\mathbf{v_i} = \{v_{i,1},v_{i,2},\dots,v_{i,J}\}$, where the ballot is in the valid ballot space $\mathbf{v_i} \in \mathbf{\Omega}$. Then the voter run the $(\mathbf{c_{i}}, \pi_{i}) \leftarrow Encrypt(\mathbf{PK},vk,\mathbf{v_{i}})$ algorithms where the $\mathbf{c_i}$ is the encrypted ballot and the proof of ballot validity is denoted by $\pi_i$.

Then $V_i$ Posts $(\mathbf{c_{i}}, \pi_{i})$ to $\mathbf{BB}$ with the help of $\mathbf{HA}$ smart contract so $V_i$ doesn't have to pay for Tx herself. Then $\mathbf{BB}$ does the following checks:
1. is the time.now() in then valid interval between $startTime$ and $endTime$? 
2. is the original sender in the eligible Voters set $\mathcal{V}$?
3. Does $\{1,0\} \leftarrow VerifyBallot(\mathbf{c_i}, \pi_i,vk)$ Return true?
If any of the above is negative, then $\mathbf{BB}$ rejects the transaction and accept the transaction otherwise. if $V_i$ already submitted a successful ballot, then it gets replaced with the last one.

Now tuple $(\mathbf{c_{i}}, \pi_{i})$ associated with $V_i$ is saved to $\mathbf{BB}$ and any could verify the ballot with $VerifyBallot$ algorithm.

> [!NOTE] Current design
> - **Eligibility check.** $\mathbf{BB}$ does not store the voters' keys. It checks a Merkle proof of the voter's credential against the stored root, together with the voter's signature.
> - **Proof check.** $\mathbf{BB}$ does not run $VerifyBallot$ (see the note on zero-knowledge proofs). It records the ballot as pending; Core-API verifies the proof and posts a final status that never changes, and the verifiers re-check it later.
> - **Re-voting** follows the election's policy, and each credential may submit only a limited number of ballots.
> - **Receipts.** The voter's client keeps the ballot's hash and shows a receipt, so the voter can check with a tool of their choice that exactly their ballot was recorded ([ballot submission](protocols/ballot-submission.md)).



### Tally process

All the below processes should be done after the $endTime$. 

Now encrypted tally $\mathbf{c_tally}$ is calculated homomorphically by all $\mathbf{c_i}$ in $\mathbf{BB}$ with respect to $\mathsf{Rules}$. for verification purposes, anyone could calculate $\mathbf{c_tally}$ independently and compare it with the one on $\mathbf{BB}$. 

Each authority $A_k$ Run $(\delta_{k},\pi_{k}) \leftarrow PartialDecrypt(sk_{i},vk,\mathbf{c_{tally}})$ algorithm where $\delta_k$ is the partial decryption of $\mathbf{c_tally}$ and $\pi_k$ is the proof that partial decryption is actually derived from the $PartialDecrypt$ algorithm with public inputs of encrypted tally and verification key and private input $sk_k$.

then $A_k$ posts $(\delta_{k},\pi_{k})$ to $\mathbf{BB}$ with the help of $\mathbf{HA}$ accounts. When Tx reaches to $\mathbf{BB}$ it does the following:
1. Is the now time after $endTime$?
2. Is the sender in the $\mathcal{A}$?
3. Does $\{1,0\} \leftarrow VerifyDecrypt(\mathbf{\delta_k}, \pi_k,vk)$ Return true?
If the answer for all the above question is true, then the tuple $(\delta_{k},\pi_{k})$ associated to authority $A_k$ is saved to $\mathbf{BB}$. Every one could verify the Decryption too.

After all $K$ authority Posted their partial decryption, the $\mathbf{BB}$ Runs the $\mathbf{v_{tally}} \leftarrow CombineDecryption(\delta_{k}: \delta \in \mathbf{BB})$  Algorithm and Saves the result. Anyone could do the same process for the partial decryptions and verify the correctness of calculations.

$\mathbf{v_tally} = \{v_{tally,1},v_{tally,2},\dots, v_{tally,J}\}$ is the final result of the election and $v_{tally,j}$ is the output of the election $\mathcal{E}$ for Candidate $C_j$.

> [!NOTE] Current design
> The tally process adds safeguards that an honest $\mathbf{BB}$ computing on chain would not need, but an off-chain computation does ([threshold decryption](protocols/threshold-decryption.md)):
> - **Decryption oracle.** Whoever posts $\mathbf{c}_{\text{tally}}$ could post a single voter's ballot instead, and honest key holders would decrypt it. Decryption may therefore start only after $q$ approved verifiers have re-verified the ballots and attested this exact tally on $\mathbf{BB}$, and only if it counts at least a minimum number of ballots, so that no ballot is ever decrypted alone ([BA-22](adr/Base_Architecture.md#ba-22-tally-attestations)).
> - **Threshold, not all.** Any $t$ valid partial decryptions suffice, not all $K$.
> - **Order and result.** Core-API posts its own partial first, so it cannot see the result and then withhold its share. The verifiers check the partials, combine them and attest the result; with $q$ attestations anyone may post it ([BA-23](adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)).
> - **Deadlines.** Every step after voting has a deadline. If the attestations or enough partials are missing, the attempt fails and the election can be run again ([BA-16](adr/Base_Architecture.md#ba-16-deadline-schedule)).
>
> Fairness holds as required: no partial decryption is accepted before voting ends. Turnout, however, is public while voting is open, and $t$ colluding key holders could decrypt a running tally ([security model S13](security-model.md#3-security-properties)).


### $\mathcal{S_R}$ requirements

Rayshomar Voting system may be implemented in various ways. For the underlying cryptosystem, every post-quantum secure Fully Homomorphic Encryption scheme which supports Multi-Key, is desirable. 

For Zero knowledge proof system, any system that has transparent setup or distributed setup is desirable. Though we do not require the system to be fully post-quantum secure, a transparent proof system with post-quantum-oriented assumptions, such as STARK-style systems, is an relevant design option [23].

Blockchain that is going to host the bulletin board should implement Smart Contracts (or programs in other ecosystems) and also programmable Accounts are required.

The Interface should prove to participants that any cryptographic operation is done as specified and prove that they are using the same open-source implementation code.

> [!NOTE] Current design
> - **Post-quantum.** TFHE is lattice-based, so the ballot ciphertexts are believed to resist quantum attacks. Two published objects are less certain ([security model §5.1](security-model.md#51-post-quantum-status-of-published-data)). The ballot proofs are pairing-based, and whether they reveal nothing to a future quantum adversary is still to be checked. The private key-generation messages are encrypted with X25519 and published, so a future quantum computer could recover the key and decrypt every ballot ("harvest now, decrypt later"). Post-quantum protection of those messages is a research item ([BA-03](adr/Base_Architecture.md#ba-03-paper-properties-and-notation)).
> - **Proof system setup.** The ballot proofs need a common reference string. It is generated in the distributed key-generation ceremony, which meets the requirement of a distributed setup.
> - **Programmable accounts** are ERC-4337 accounts, available on most EVM chains.
> - **Proving the code.** The hashes of the approved client code are pinned on $\mathbf{BB}$ from a signed release manifest of reproducible builds, so auditors can check that the code served is the code announced. A voter in a browser cannot yet see which code ran, and relies on the page that loads it ([security model T21](security-model.md#4-threats-and-mitigations)).



### implementation

For Core, We propose use Rust programming language for it's Speed and safety measures. For MK-FHE we propose a TFHE-family scheme, whose underlying torus-based FHE construction is described in [16], subject to selecting or implementing the required multiparty variant. For ZK-SNARKs we suggest using a PLONK-family system [22] for now and consider transparent, post-quantum-oriented systems such as STARKs [23] where their performance and proof-size trade-offs are acceptable. The specific interoperability of Rust libraries is an implementation choice of Rayshomar and should be validated experimentally rather than treated as an established cryptographic result. Finally suggest to wrap final encryption and decryption modules in a Web Assembly(WASM) Rust program for in device calculations of voters and authorities. For Blockchain connection and management library like Alloy in Rust is also a powerful and reliable choice.

We also need an API for connection to Interface and management of other instances of the core.
Axum (Rust) is again great choice and for Database postgres has proven to be reliable. Also smooth integration with kubernetes and docker is a must for program scalability.

For Interface, any decision is handed to its engineers. But it must ensure high availability and system fault-tolerance.

> [!NOTE] Current design
> Rayshomar-Core follows this stack (Rust, TFHE-rs, WebAssembly, Alloy, Axum, PostgreSQL) with two changes. It uses threshold rather than multi-key TFHE (see the note on multi-party computation). And it uses TFHE-rs's own zero-knowledge proof of knowledge instead of a PLONK or STARK system: that proof is built for TFHE ciphertexts and runs on voters' devices, while proving TFHE encryption inside a general-purpose SNARK costs far more ([BA-04](adr/Base_Architecture.md#ba-04-homomorphic-sanitization), [BA-09](adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)).
>
> Authorities do not use WebAssembly in a browser. They run a native key-holder program, because a web page served by the Interface could read their key shares ([BA-08](adr/Base_Architecture.md#ba-08-native-key-holder-agent)).


# Our contributions and Remaining Challenges 
## Our contribution
- We created a specific and high-precision definition for an ideal voting system that could be used in future to improve its definition or build practical systems like Rayshomar on it
- We shows an survey-like gradual build-up of a voting system, analyzed it and improved it. it could be used for future works on voting systems to avoid doing the same mistakes as the early voting systems that we created. it also helps researchers without voting-system or cryptography backgrounds to quickly understand state of the art systems.
- Split between the Core and The interface improves the practicality of such systems and takes us one step closer to the final Ideal voting system that could be widely used.

## Remaining challenges
- Unfortunately we couldn't find a way to fully satisfy the Coercion-Resistance of the system. Coercion resistance is a stronger property than ballot secrecy and receipt-freeness and remains difficult for remote voting systems under powerful adversarial models [3], [4]. One problem that keep us from reaching so is to find a way to let the Voter Revote without anyone noticing he revoted while preserving any other properties.
- The MK-FHE protocol assumed by Rayshomar requires every authority to participate in the decryption process. This could hurt the system with the fact that even one authority could refrain to participate which lead to Results to be lost as long as that authority refuse to participate. Threshold-FHE and multiparty-HE literature shows that threshold decryption and distributed key generation are possible in other constructions [26]–[28]; adapting such a construction to Rayshomar's exact FHE and proof stack is therefore an engineering and protocol-design challenge rather than an unrealized primitive.
- If Voters devices and authorities were infected by malwares, then it could potentially change to ballots or steal the keys which could be catastrophic. how could we ensure the participants devices are safe to works with?

> [!NOTE] Current design
> Status of these challenges in the current design:
> - **Coercion resistance** is still open. Re-voting resists only weakly, and receipt-freeness is not provided. Fake credentials and anonymous re-voting are research items ([BA-20](adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)).
> - **Every authority needed for decryption** is solved by threshold decryption: any $t$ of the $n$ key holders suffice. Key generation still needs all of them.
> - **Infected devices** remain out of scope. Keys held in passkeys resist theft, and a Benaloh challenge, planned after v1, will let voters detect a client that encrypts the wrong choice.
>
> The current design adds challenges of its own ([security model §5](security-model.md#5-limitations-and-non-goals)):
> - no everlasting privacy, and only partial protection against future quantum computers;
> - pseudonymity rather than participation privacy;
> - voters trust the client they vote with for their own ballot;
> - verification is attested by $q$ verifiers rather than enforced on chain;
> - the eligibility list rests on the registration channel, which can register credentials for voters who never register themselves.


## Final words
This paper aims to set a theoretical foundation for Rayshomar Voting systems and justify its architecture and decisions through a academic lens. We hope that someday we could use this system to enhance democracy and freedom. 




# References

[1] J. Benaloh, “Verifiable secret-ballot elections,” Ph.D. dissertation, Yale University, New Haven, CT, USA, 1987.

[2] J. Benaloh and D. Tuinstra, “Receipt-free secret-ballot elections,” in *Proc. 26th Annu. ACM Symp. Theory of Computing (STOC)*, 1994, pp. 544–553, doi: 10.1145/195058.195407.

[3] A. Juels, D. Catalano, and M. Jakobsson, “Coercion-resistant electronic elections,” in *Proc. 2005 ACM Workshop on Privacy in the Electronic Society (WPES)*, 2005, pp. 61–70, doi: 10.1145/1102199.1102213.

[4] M. R. Clarkson, S. Chong, and A. C. Myers, “Civitas: Toward a secure voting system,” in *Proc. 2008 IEEE Symp. Security and Privacy*, 2008, pp. 354–368, doi: 10.1109/SP.2008.32.

[5] J. Benaloh, R. Rivest, P. Y. A. Ryan, P. B. Stark, V. Teague, and P. L. Vora, “End-to-end verifiability,” arXiv:1504.03778, 2015.

[6] R. Cramer, R. Gennaro, and B. Schoenmakers, “A secure and optimally efficient multi-authority election scheme,” *European Trans. Telecommunications*, vol. 8, no. 5, pp. 481–490, 1997, doi: 10.1002/ett.4460080506.

[7] L. Lamport, R. Shostak, and M. Pease, “The Byzantine generals problem,” *ACM Trans. Programming Languages and Systems*, vol. 4, no. 3, pp. 382–401, 1982, doi: 10.1145/357172.357176.

[8] S. Nakamoto, “Bitcoin: A peer-to-peer electronic cash system,” 2008.

[9] G. Wood, “Ethereum: A secure decentralised generalised transaction ledger,” *Ethereum Project Yellow Paper*, pp. 1–32, 2014.

[10] P. McCorry, S. F. Shahandashti, and F. Hao, “A smart contract for boardroom voting with maximum voter privacy,” in *Financial Cryptography and Data Security (FC 2017)*, LNCS 10322, 2017, pp. 357–375, doi: 10.1007/978-3-319-70972-7_20.

[11] R. L. Rivest, L. Adleman, and M. L. Dertouzos, “On data banks and privacy homomorphisms,” in *Foundations of Secure Computation*, R. A. DeMillo, D. P. Dobkin, A. K. Jones, and R. J. Lipton, Eds. New York, NY, USA: Academic Press, 1978, pp. 169–180.

[12] R. L. Rivest, A. Shamir, and L. Adleman, “A method for obtaining digital signatures and public-key cryptosystems,” *Commun. ACM*, vol. 21, no. 2, pp. 120–126, 1978, doi: 10.1145/359340.359342.

[13] P. Paillier, “Public-key cryptosystems based on composite degree residuosity classes,” in *Advances in Cryptology—EUROCRYPT ’99*, LNCS 1592, 1999, pp. 223–238, doi: 10.1007/3-540-48910-X_16.

[14] C. Gentry, “Fully homomorphic encryption using ideal lattices,” in *Proc. 41st Annu. ACM Symp. Theory of Computing (STOC)*, 2009, pp. 169–178, doi: 10.1145/1536414.1536440.

[15] Z. Brakerski, C. Gentry, and V. Vaikuntanathan, “(Leveled) fully homomorphic encryption without bootstrapping,” in *Proc. 3rd Innovations in Theoretical Computer Science Conf. (ITCS)*, 2012, pp. 309–325, doi: 10.1145/2090236.2090262.

[16] I. Chillotti, N. Gama, M. Georgieva, and M. Izabachène, “TFHE: Fast fully homomorphic encryption over the torus,” *J. Cryptology*, vol. 33, no. 1, pp. 34–91, 2020, doi: 10.1007/s00145-019-09319-x.

[17] S. Goldwasser, S. Micali, and C. Rackoff, “The knowledge complexity of interactive proof systems,” *SIAM J. Computing*, vol. 18, no. 1, pp. 186–208, 1989, doi: 10.1137/0218012.

[18] A. Shamir, “IP = PSPACE,” *J. ACM*, vol. 39, no. 4, pp. 869–877, 1992, doi: 10.1145/146585.146609.

[19] A. Fiat and A. Shamir, “How to prove yourself: Practical solutions to identification and signature problems,” in *Advances in Cryptology—CRYPTO ’86*, LNCS 263, 1987, pp. 186–194, doi: 10.1007/3-540-47721-7_12.

[20] J. Groth, “On the size of pairing-based non-interactive arguments,” in *Advances in Cryptology—EUROCRYPT 2016, Part II*, LNCS 9666, 2016, pp. 305–326, doi: 10.1007/978-3-662-49896-5_11.

[21] A. Kate, G. M. Zaverucha, and I. Goldberg, “Constant-size commitments to polynomials and their applications,” in *Advances in Cryptology—ASIACRYPT 2010*, LNCS 6477, 2010, pp. 177–194, doi: 10.1007/978-3-642-17373-8_11.

[22] A. Gabizon, Z. J. Williamson, and O. Ciobotaru, “PLONK: Permutations over Lagrange-bases for oecumenical noninteractive arguments of knowledge,” *IACR Cryptology ePrint Archive*, Report 2019/953, 2019.

[23] E. Ben-Sasson, I. Bentov, Y. Horesh, and M. Riabzev, “Scalable, transparent, and post-quantum secure computational integrity,” *IACR Cryptology ePrint Archive*, Report 2018/046, 2018.

[24] A. Shamir, “How to share a secret,” *Commun. ACM*, vol. 22, no. 11, pp. 612–613, 1979, doi: 10.1145/359168.359176.

[25] A. López-Alt, E. Tromer, and V. Vaikuntanathan, “On-the-fly multiparty computation on the cloud via multikey fully homomorphic encryption,” in *Proc. 44th Annu. ACM Symp. Theory of Computing (STOC)*, 2012, pp. 1219–1234, doi: 10.1145/2213977.2214086.

[26] G. Asharov, A. Jain, A. López-Alt, E. Tromer, V. Vaikuntanathan, and D. Wichs, “Multiparty computation with low communication, computation and interaction via threshold FHE,” in *Advances in Cryptology—EUROCRYPT 2012*, LNCS 7237, 2012, pp. 483–501, doi: 10.1007/978-3-642-29011-4_29.

[27] C. Mouchet, J. Troncoso-Pastoriza, J.-P. Bossuat, and J.-P. Hubaux, “Multiparty homomorphic encryption from ring-learning-with-errors,” *Proc. Privacy Enhancing Technologies*, vol. 2021, no. 4, pp. 291–311, 2021, doi: 10.2478/popets-2021-0071.

[28] M. Dahl, D. Demmler, S. El Kazdadi, A. Meyre, J.-B. Orfila, D. Rotaru, N. P. Smart, S. Tap, and M. Walter, “Noah's Ark: Efficient threshold-FHE using noise flooding,” *IACR Cryptology ePrint Archive*, Report 2023/815, 2023; also presented at WAHC 2023.
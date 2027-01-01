//! Native voter and registration commands. See cli/README.md.

use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};

use alloy_primitives::{Address, B256};
use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use protocol::encoding::CredentialKind;
use protocol::ids::{AttemptId, StrictHex};
use protocol::merkle::Role;
use protocol::sealed_secret::SealedSecret;
use rayshomar_cli::{self as client, HttpBoard};
use serde_json::Value;
use signing::SigningKey;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Rayshomar native client. No-chain voting is for tests only."
)]
struct Cli {
    /// Core-API origin (HTTPS or loopback HTTP).
    #[arg(long, global = true, default_value = "http://127.0.0.1:4591")]
    api: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Curve {
    P256,
    Secp256k1,
}

#[derive(Clone, Copy, ValueEnum)]
enum Participant {
    Voter,
    Authority,
}

#[derive(Args)]
struct Board {
    /// Attempt UUID v7.
    #[arg(long)]
    attempt: AttemptId,
    /// Independently trusted operator address.
    #[arg(long, value_parser = Address::from_strict_hex)]
    operator: Address,
}

impl Board {
    fn connect(&self, api: &str) -> Result<HttpBoard> {
        let token = Zeroizing::new(
            std::env::var("RAYSHOMAR_BOARD_TOKEN")
                .context("set RAYSHOMAR_BOARD_TOKEN for development board reads")?,
        );
        HttpBoard::new(api, &token, self.attempt, self.operator)
    }
}

#[cfg(feature = "insecure-dev")]
#[derive(Args)]
struct Authority {
    #[command(flatten)]
    board: Board,
    /// Registered authority signing key.
    #[arg(long)]
    key: PathBuf,
    /// Private per-attempt snapshot and sealed share.
    #[arg(long)]
    state: PathBuf,
    /// Trusted Kubo RPC origin for committed artifacts.
    #[arg(long)]
    kubo: String,
}

#[cfg(feature = "insecure-dev")]
#[derive(Subcommand)]
enum Dkg {
    /// Review the configuration, approve round zero and wait for the keys.
    Join(Authority),
}

#[cfg(feature = "insecure-dev")]
impl Authority {
    fn run(self, api: &str, join: bool) -> Result<Value> {
        let board = self.board.connect(api)?;
        let pass = secret("Authority passphrase: ")?;
        let key = SigningKey::unlock(&read_key(&self.key)?, pass.as_bytes())?;
        let agent =
            client::agent::Agent::new(&board, &self.kubo, &key, pass.as_bytes(), &self.state)?;
        eprintln!(
            "Development only. The dealer and a threshold of published shares can expose the election key."
        );
        loop {
            let done = if join {
                agent.join(|review| {
                    eprintln!("{review:#}");
                    eprintln!("Compare all 32 hex digits of each fingerprint out of band. Type APPROVE to sign this configuration.");
                    let mut answer = String::new();
                    io::stdin().read_line(&mut answer).is_ok() && answer.trim() == "APPROVE"
                })?
            } else {
                agent.decrypt()?
            };
            if done {
                return Ok(
                    serde_json::json!({"attempt":self.board.attempt, "test_election":true,
                    "status": if join { "keys_checked" } else { "partial_posted" }}),
                );
            }
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    }
}

#[cfg(feature = "insecure-dev")]
#[derive(Args)]
struct Audit {
    #[command(flatten)]
    board: Board,
    /// Trusted Kubo RPC origin for committed artifacts.
    #[arg(long)]
    kubo: String,
}

#[cfg(feature = "insecure-dev")]
#[derive(Args)]
struct Attest {
    #[command(flatten)]
    audit: Audit,
    /// Encrypted secp256k1 account key of an approved verifier.
    #[arg(long)]
    key: PathBuf,
}

#[cfg(feature = "insecure-dev")]
impl Audit {
    fn run(self, api: &str, action: client::verifier::Action<'_>) -> Result<Value> {
        client::verifier::verify(&self.board.connect(api)?, &self.kubo, action)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Rebuild the counted list and canonical tally from the signed board.
    #[cfg(feature = "insecure-dev")]
    VerifyTally(Audit),
    /// Verify and sign the posted tally with an approved account.
    #[cfg(feature = "insecure-dev")]
    AttestTally(Attest),
    /// Verify the tally and partials, then sign the decoded result.
    #[cfg(feature = "insecure-dev")]
    AttestResult(Attest),
    /// Audit a finished no-chain attempt using public inputs.
    #[cfg(feature = "insecure-dev")]
    Verify(Audit),
    /// Development key generation on a signed no-chain board.
    #[cfg(feature = "insecure-dev")]
    #[command(subcommand)]
    Dkg(Dkg),
    /// Wait for the attested tally and Core partial, then submit an authority partial.
    #[cfg(feature = "insecure-dev")]
    Decrypt(Authority),
    /// Create a new encrypted key file. Read the passphrase from the terminal or stdin.
    Keygen {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        kind: Curve,
        #[arg(long, default_value = "voter")]
        role: Participant,
    },
    /// Register with a one-time token, or prepare an offline voter upload.
    Register {
        #[arg(long)]
        key: PathBuf,
        /// Voters only. Path to the JSON registration context.
        #[arg(long)]
        upload_context: Option<PathBuf>,
    },
    /// Encrypt and post a test ballot. Save its commitment before submission.
    Vote {
        #[command(flatten)]
        board: Board,
        #[arg(long)]
        key: PathBuf,
        /// New file for the payload hash and leaf.
        #[arg(long)]
        save: PathBuf,
    },
    /// Check a saved vote against the operator-signed board.
    CheckBallot {
        #[command(flatten)]
        board: Board,
        /// File created by vote --save or the full JSON receipt printed by vote.
        #[arg(long, conflicts_with_all = ["leaf", "payload_hash"])]
        receipt: Option<PathBuf>,
        #[arg(long, required_unless_present = "receipt", value_parser = B256::from_strict_hex)]
        leaf: Option<B256>,
        #[arg(long, required_unless_present = "receipt", value_parser = B256::from_strict_hex)]
        payload_hash: Option<B256>,
    },
    /// Export verified public voting inputs for a demo voter's P-256 public key.
    BrowserInputs {
        #[command(flatten)]
        board: Board,
        #[arg(long)]
        credential: alloy_primitives::Bytes,
    },
    /// Print the verified no-chain election state.
    Inspect {
        #[command(flatten)]
        board: Board,
    },
}

fn secret(prompt: &str) -> Result<Zeroizing<String>> {
    let mut value = Zeroizing::new(String::new());
    if io::stdin().is_terminal() {
        *value = rpassword::prompt_password(prompt)?;
    } else {
        io::stdin().read_line(&mut value)?;
        let len = value.trim_end_matches(['\r', '\n']).len();
        value.truncate(len);
    }
    ensure!(!value.is_empty(), "missing input");
    Ok(value)
}

fn unlock(path: &Path) -> Result<SigningKey> {
    Ok(SigningKey::unlock(
        &read_key(path)?,
        secret("Passphrase: ")?.as_bytes(),
    )?)
}

fn read_key(path: &Path) -> Result<SealedSecret> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(256)
        .read_to_end(&mut bytes)?;
    Ok(SealedSecret::from_bytes(&bytes)?)
}

fn run(cli: Cli) -> Result<Value> {
    #[cfg(feature = "insecure-dev")]
    use client::verifier::Action;
    match cli.command {
        #[cfg(feature = "insecure-dev")]
        Command::VerifyTally(a) => a.run(&cli.api, Action::VerifyTally),
        #[cfg(feature = "insecure-dev")]
        Command::AttestTally(a) => a.audit.run(&cli.api, Action::AttestTally(&unlock(&a.key)?)),
        #[cfg(feature = "insecure-dev")]
        Command::AttestResult(a) => a
            .audit
            .run(&cli.api, Action::AttestResult(&unlock(&a.key)?)),
        #[cfg(feature = "insecure-dev")]
        Command::Verify(a) => a.run(&cli.api, Action::Verify),
        #[cfg(feature = "insecure-dev")]
        Command::Dkg(Dkg::Join(options)) => options.run(&cli.api, true),
        #[cfg(feature = "insecure-dev")]
        Command::Decrypt(options) => options.run(&cli.api, false),
        Command::Keygen { key, kind, role } => {
            let kind = match kind {
                Curve::P256 => CredentialKind::P256,
                Curve::Secp256k1 => CredentialKind::Secp256k1,
            };
            let role = match role {
                Participant::Voter => Role::Voter,
                Participant::Authority => Role::Authority,
            };
            let pass = secret("New passphrase: ")?;
            if io::stdin().is_terminal() {
                ensure!(pass == secret("Repeat passphrase: ")?, "passphrases differ");
            }
            let (spk, sealed) = signing::generate_keypair(kind, role, pass.as_bytes())?;
            client::save_new(&key, &sealed.to_bytes())?;
            Ok(client::public_key(&spk))
        }
        Command::Register {
            key,
            upload_context,
        } => {
            let key = unlock(&key)?;
            if let Some(path) = upload_context {
                return client::voter_upload(&key, &std::fs::read(path)?);
            }
            client::register(&cli.api, &key, &secret("Registration token: ")?)
        }
        Command::Vote { board, key, save } => {
            let board = board.connect(&cli.api)?;
            let key = unlock(&key)?;
            let choice = secret("Candidate index (starting at 0) or blank: ")?;
            let choices = if choice.as_str() == "blank" {
                vec![]
            } else {
                vec![
                    choice
                        .parse::<u16>()
                        .context("expected an index or blank")?,
                ]
            };
            client::vote(&board, &key, &choices, &save)
        }
        Command::CheckBallot {
            board,
            receipt,
            leaf,
            payload_hash,
        } => {
            let board = board.connect(&cli.api)?;
            if let Some(path) = receipt {
                return client::check_saved(&board, &std::fs::read(path)?);
            }
            let leaf = leaf.context("missing leaf")?;
            let hash = payload_hash.context("missing payload hash")?;
            client::check_ballot(&board, leaf, hash)
        }
        Command::BrowserInputs { board, credential } => {
            client::browser_inputs(&board.connect(&cli.api)?, &credential)
        }
        Command::Inspect { board } => client::inspect(&board.connect(&cli.api)?),
    }
}

fn main() -> Result<()> {
    let result = run(Cli::parse())?;
    println!("{result}");
    Ok(())
}

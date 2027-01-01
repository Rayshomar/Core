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

#[derive(Subcommand)]
enum Command {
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
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(256)
        .read_to_end(&mut bytes)?;
    let sealed = SealedSecret::from_bytes(&bytes)?;
    Ok(SigningKey::unlock(
        &sealed,
        secret("Passphrase: ")?.as_bytes(),
    )?)
}

fn run(cli: Cli) -> Result<Value> {
    match cli.command {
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
        Command::Inspect { board } => client::inspect(&board.connect(&cli.api)?),
    }
}

fn main() -> Result<()> {
    let result = run(Cli::parse())?;
    println!("{result}");
    Ok(())
}

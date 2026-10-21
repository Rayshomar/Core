//! CLI of the tally-determinism harness; see README.md.

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use tally_determinism::{Knobs, Report, SCHEMA, compare, run, summary};

#[derive(Parser)]
#[command(about = "Seeded cipher-tally harness: fingerprints every stage (review FEAS-03)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the pipeline once and write the JSON report.
    Run {
        #[command(flatten)]
        knobs: Knobs,
        /// Report path; default `results/<hostname>/<knobs>.json`.
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Compare reports stage by stage; exits 1 if any stage differs.
    Compare {
        #[arg(required = true, num_args = 2..)]
        reports: Vec<PathBuf>,
    },
    /// Markdown summary of a results tree `<dir>/<machine>/<build>/<cell>_r<k>.json`.
    Summary {
        #[arg(default_value = "results")]
        dir: PathBuf,
    },
}

fn main() -> ExitCode {
    match try_main() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn try_main() -> tally_determinism::Result<ExitCode> {
    match Cli::parse().cmd {
        Cmd::Run { knobs, out } => {
            let report = run(&knobs)?;
            let out = out.unwrap_or_else(|| {
                PathBuf::from("results")
                    .join(&report.environment.hostname)
                    .join(format!("{}.json", knobs.name()))
            });
            if let Some(dir) = out.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&out, serde_json::to_string_pretty(&report)? + "\n")?;
            eprintln!(
                "{}: tally {:?} (expected {:?}, ok: {}), timings {:?}",
                out.display(),
                report.check.decrypted,
                report.check.expected,
                report.check.ok,
                report.timings_ms
            );
            Ok(if report.check.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Cmd::Compare { reports } => {
            let names: Vec<String> = reports.iter().map(|p| p.display().to_string()).collect();
            let parsed = reports
                .iter()
                .map(|p| -> tally_determinism::Result<Report> {
                    let r: Report = serde_json::from_slice(&std::fs::read(p)?)?;
                    if r.schema != SCHEMA {
                        return Err(format!(
                            "{}: schema {} (expected {SCHEMA})",
                            p.display(),
                            r.schema
                        )
                        .into());
                    }
                    Ok(r)
                })
                .collect::<tally_determinism::Result<Vec<_>>>()?;
            let (text, agree) = compare::compare(&names, &parsed);
            print!("{text}");
            Ok(if agree {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Cmd::Summary { dir } => {
            print!("{}", summary::summary(&summary::load(&dir)?));
            Ok(ExitCode::SUCCESS)
        }
    }
}

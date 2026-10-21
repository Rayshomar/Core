//! `compare`: per stage, which runs agree, and the first diverging stage.

use crate::Report;
use std::fmt::Write;

type Elements = Vec<(String, String)>;

fn list(name: &str, v: &[String]) -> Elements {
    v.iter()
        .enumerate()
        .map(|(i, h)| (format!("{name}[{i}]"), h.clone()))
        .collect()
}

fn nested(name: &str, v: &[Vec<String>]) -> Elements {
    v.iter()
        .enumerate()
        .flat_map(|(i, b)| {
            b.iter()
                .enumerate()
                .map(move |(j, h)| (format!("{name}[{i}][{j}]"), h.clone()))
        })
        .collect()
}

/// The report's digests as `(stage, [(element, hash)])`, in pipeline order.
pub fn stages(r: &Report) -> Vec<(&'static str, Elements)> {
    let (i, s) = (&r.inputs, &r.stages);
    let one = |name: &str, h: &String| vec![(name.to_owned(), h.clone())];
    vec![
        ("input.client_key", one("client_key", &i.client_key)),
        ("input.key_set", one("key_set", &i.key_set)),
        (
            "input.compact_public_key",
            one("compact_public_key", &i.compact_public_key),
        ),
        ("input.crs", one("crs", &i.crs)),
        ("input.ballots", list("ballot", &i.ballots)),
        ("server_key", one("server_key", &s.server_key)),
        ("expanded", nested("expanded", &s.expanded)),
        ("valid", list("valid", &s.valid)),
        ("sanitized", nested("sanitized", &s.sanitized)),
        ("widened", nested("widened", &s.widened)),
        ("tally", list("tally", &s.tally)),
    ]
}

/// Labels runs A, B, … in argument order.
fn label(i: usize) -> String {
    if i < 26 {
        ((b'A' + i as u8) as char).to_string()
    } else {
        format!("R{i}")
    }
}

/// Compares reports; returns the text and whether every stage agrees across all runs.
pub fn compare(names: &[String], reports: &[Report]) -> (String, bool) {
    let mut out = String::new();
    for (i, (n, r)) in names.iter().zip(reports).enumerate() {
        let e = &r.environment;
        writeln!(
            out,
            "{} = {n}\n    {} | {} | fft {} {} | threads {} | {} | tally ok: {}",
            label(i),
            e.hostname,
            e.cpu_model,
            e.fft_simd_path,
            e.fft_algo,
            e.threads,
            r.knobs.name(),
            r.check.ok
        )
        .unwrap();
    }
    let k0 = &reports[0].knobs;
    if reports
        .iter()
        .any(|r| (r.knobs.seed, r.knobs.n, r.knobs.l, r.knobs.pbs) != (k0.seed, k0.n, k0.l, k0.pbs))
    {
        writeln!(
            out,
            "note: runs differ in seed, n, l or pbs, so their inputs differ by design"
        )
        .unwrap();
    }
    writeln!(out).unwrap();

    let diffs = diff(&reports.iter().collect::<Vec<_>>());
    for d in &diffs {
        if d.groups.len() == 1 {
            writeln!(out, "{:<26} agree", d.stage).unwrap();
            continue;
        }
        let groups_text: Vec<_> = d
            .groups
            .iter()
            .map(|m| m.iter().map(|&i| label(i)).collect::<Vec<_>>().join(","))
            .collect();
        // The decompressed server key holds Fourier-domain floats; the computation may still agree.
        let info = if d.stage == "server_key" {
            " (informational)"
        } else {
            ""
        };
        writeln!(
            out,
            "{:<26} DIFFER  {}  first at {}{info}",
            d.stage,
            groups_text.join(" | "),
            d.first_at
        )
        .unwrap();
    }
    writeln!(out).unwrap();
    let first = first_divergence(&diffs);
    match first {
        None => writeln!(out, "all stages agree").unwrap(),
        Some(d) => writeln!(out, "first diverging stage: {} ({})", d.stage, d.first_at).unwrap(),
    }
    (out, first.is_none())
}

/// How one stage compares across runs.
pub struct StageDiff {
    /// Stage name, as in [`stages`].
    pub stage: &'static str,
    /// Run indexes grouped by identical digests; a single group means the stage agrees.
    pub groups: Vec<Vec<usize>>,
    /// First differing element, empty if the stage agrees.
    pub first_at: String,
}

/// Per stage, which of `reports` have identical digests.
pub fn diff(reports: &[&Report]) -> Vec<StageDiff> {
    let per_run: Vec<_> = reports.iter().map(|r| stages(r)).collect();
    let mut out = Vec::new();
    for (s, (stage, _)) in per_run[0].iter().enumerate() {
        // Group runs with identical element lists.
        let mut groups: Vec<(&Elements, Vec<usize>)> = Vec::new();
        for (i, run) in per_run.iter().enumerate() {
            let el = &run[s].1;
            match groups.iter_mut().find(|(g, _)| *g == el) {
                Some((_, members)) => members.push(i),
                None => groups.push((el, vec![i])),
            }
        }
        let base = &per_run[0][s].1;
        let first_at = if groups.len() == 1 {
            String::new()
        } else {
            (0..per_run.iter().map(|r| r[s].1.len()).max().unwrap())
                .find(|&e| per_run.iter().any(|r| r[s].1.get(e) != base.get(e)))
                .map(|e| {
                    per_run
                        .iter()
                        .find_map(|r| r[s].1.get(e))
                        .map_or(format!("element {e}"), |(n, _)| n.clone())
                })
                .unwrap_or_default()
        };
        out.push(StageDiff {
            stage,
            groups: groups.into_iter().map(|(_, m)| m).collect(),
            first_at,
        });
    }
    out
}

/// The first differing stage, ignoring the informational `server_key`.
pub fn first_divergence(diffs: &[StageDiff]) -> Option<&StageDiff> {
    diffs
        .iter()
        .find(|d| d.groups.len() > 1 && d.stage != "server_key")
}

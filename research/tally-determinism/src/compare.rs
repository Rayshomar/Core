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

    let per_run: Vec<_> = reports.iter().map(stages).collect();
    let mut first: Option<(String, String)> = None;
    for (s, (stage, _)) in per_run[0].iter().enumerate() {
        // Group runs with identical element lists.
        let mut groups: Vec<(&Elements, Vec<String>)> = Vec::new();
        for (i, run) in per_run.iter().enumerate() {
            let el = &run[s].1;
            match groups.iter_mut().find(|(g, _)| *g == el) {
                Some((_, members)) => members.push(label(i)),
                None => groups.push((el, vec![label(i)])),
            }
        }
        if groups.len() == 1 {
            writeln!(out, "{stage:<26} agree").unwrap();
            continue;
        }
        let groups_text: Vec<_> = groups.iter().map(|(_, m)| m.join(",")).collect();
        let base = &per_run[0][s].1;
        let at = (0..per_run.iter().map(|r| r[s].1.len()).max().unwrap())
            .find(|&e| per_run.iter().any(|r| r[s].1.get(e) != base.get(e)))
            .map(|e| {
                per_run
                    .iter()
                    .find_map(|r| r[s].1.get(e))
                    .map_or(format!("element {e}"), |(n, _)| n.clone())
            })
            .unwrap_or_default();
        // The decompressed server key holds Fourier-domain floats; the computation may still agree.
        let info = if *stage == "server_key" {
            " (informational)"
        } else {
            ""
        };
        writeln!(
            out,
            "{stage:<26} DIFFER  {}  first at {at}{info}",
            groups_text.join(" | ")
        )
        .unwrap();
        if info.is_empty() {
            first.get_or_insert(((*stage).to_owned(), at));
        }
    }
    writeln!(out).unwrap();
    match &first {
        None => writeln!(out, "all stages agree").unwrap(),
        Some((stage, at)) => writeln!(out, "first diverging stage: {stage} ({at})").unwrap(),
    }
    (out, first.is_none())
}

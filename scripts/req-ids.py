#!/usr/bin/env python3
"""Requirement-ID coverage check (ADR-0064 section 1). Python 3 standard library only.

Usage (from the repo root): python3 scripts/req-ids.py [--root DIR] [--report FILE]
Exit code 0 when the check passes; errors are printed to stderr as `path:line: message`.

Definitions: `**[XX-nn]**` in docs/protocols/*.md and docs/security-model.md, XX one of
BT BS EL KG TD DF CO SM. An ID is struck through when `~~` opens before it on its line and
is not closed yet, or when `~~` follows it directly (`**[BS-07]** ~~text~~`); so both
`~~**[BS-07]** text~~` and `~~**[BS-07]**~~` count. A second definition is an error.

Section status: each ID belongs to the nearest preceding heading. A section is done (its IDs
need tests) when the first status marker (check mark, construction, triangle ruler, question
mark) in its heading text, or else in a `**Status:**` line before the next heading, is the
check mark. With neither, the nearest ancestor heading that has one decides, then the first
`**Status:**` line of the document. Only the check mark makes a section done, so
`📐 since ADR-NNNN`, 🚧 and ❓ are not done.

Citations: `[XX-nn]` in *.rs (src/, protocol/, cli/, wasm/ and any tests/ dir), *.sol
(contracts/src, script, test), *.sql (db/migrations) and the no-chain election test.
Errors: a cited ID that is not defined
or is struck through; an ID of a done section without a test citation.

Test citation: Rust under a tests/ dir, inside a #[cfg(test)] module, or in the comment and
attribute block directly above a #[test] / #[tokio::test] / #[sqlx::test] fn; Solidity in
contracts/test/**/*.t.sol. It is *pending* when that test has #[ignore ...] or `vm.skip(true)`;
pending citations satisfy the check and are listed separately in the report.

shortcut: braces are counted without parsing strings or comments, and a citation in the body
of an ignored test is not marked pending; upgrade if a real file trips it.
"""
import argparse
import os
import re
import sys
from pathlib import Path

PREFIXES = "BT|BS|EL|KG|TD|DF|CO|SM"
DEF_RE = re.compile(r"\*\*\[((?:%s)-\d+)\]\*\*" % PREFIXES)
CITE_RE = re.compile(r"\[((?:%s)-\d+)\]" % PREFIXES)
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)")
MARKER_RE = re.compile("[✅🚧📐❓]")
TEST_ATTR_RE = re.compile(r"#\[(?:test|tokio::test|sqlx::test)\b")
FN_RE = re.compile(r"(pub(\([^)]*\))?\s+)?(async\s+)?fn\b")
SKIP_DIRS = {"target", "out", "wasm-dist", "docs", ".git", ".cargo", ".cache", "node_modules",
             "graphify-out", "scripts"}


def first_marker(text):
    m = MARKER_RE.search(text)
    return m.group(0) if m else None


def parse_docs(root, errors):
    """Return ({id: dict(doc, line, struck, done)}, [doc paths])."""
    docs = sorted((root / "docs" / "protocols").glob("*.md")) + [root / "docs" / "security-model.md"]
    docs = [d for d in docs if d.is_file()]
    defs = {}
    for doc in docs:
        rel = doc.relative_to(root).as_posix()
        lines = doc.read_text(encoding="utf-8").splitlines()
        doc_status = next((first_marker(l) for l in lines if "**Status:**" in l), None)
        stack = []  # [level, marker] of the open headings
        for n, line in enumerate(lines, 1):
            h = HEADING_RE.match(line)
            if h:
                level = len(h.group(1))
                while stack and stack[-1][0] >= level:
                    stack.pop()
                stack.append([level, first_marker(h.group(2))])
            elif "**Status:**" in line and stack and stack[-1][1] is None:
                stack[-1][1] = first_marker(line.split("**Status:**", 1)[1])
            for m in DEF_RE.finditer(line):
                before, after = line[: m.start()], line[m.end():]
                struck = before.count("~~") % 2 == 1 or after.lstrip().startswith("~~")
                status = next((s[1] for s in reversed(stack) if s[1]), None) or doc_status
                i = m.group(1)
                if i in defs:
                    errors.append(f"{rel}:{n}: duplicate definition of [{i}] (first at {defs[i]['doc']}:{defs[i]['line']})")
                else:
                    defs[i] = dict(doc=rel, line=n, struck=struck, done=status == "✅")
    return defs, [d.relative_to(root).as_posix() for d in docs]


def source_files(root):
    demo = "scripts/no-chain/election.py"
    if (root / demo).is_file():
        yield root / demo, demo
    for dirpath, dirs, files in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and (rel_dir / d).as_posix() != "contracts/lib")
        for f in sorted(files):
            parts = (rel_dir / f).parts
            suffix = Path(f).suffix
            if suffix == ".rs" and (parts[0] in ("src", "protocol", "cli", "wasm") or "tests" in parts[:-1]):
                pass
            elif suffix == ".sol" and parts[0] == "contracts" and parts[1:2] in (("src",), ("script",), ("test",)):
                pass
            elif suffix == ".sql" and parts[:2] == ("db", "migrations"):
                pass
            else:
                continue
            yield Path(dirpath) / f, "/".join(parts)


def rust_kinds(rel, lines):
    """Per line: 'code', 'test' or 'pending'."""
    kinds = ["test" if "tests" in rel.split("/")[:-1] else "code"] * len(lines)
    # #[cfg(test)] module spans, by brace counting
    armed, depth = False, None
    for i, l in enumerate(lines):
        if depth is None:
            armed = armed or "#[cfg(test)]" in l
            if armed and re.search(r"\bmod\b.*\{", l):
                armed, depth = False, 0
        if depth is not None:
            kinds[i] = "test"
            depth += l.count("{") - l.count("}")
            if depth <= 0:
                depth = None
    # the comment/attribute block directly above a test fn
    run = []
    for i, l in enumerate(lines):
        s = l.strip()
        if s.startswith(("//", "#[")):
            run.append(i)
            continue
        if run and FN_RE.match(s):
            text = "\n".join(lines[j] for j in run)
            if TEST_ATTR_RE.search(text):
                for j in run:
                    kinds[j] = "pending" if "#[ignore" in text else "test"
        run = []
    return kinds


def sol_kinds(rel, lines):
    if not rel.endswith(".t.sol"):
        return ["code"] * len(lines)
    kinds = ["test"] * len(lines)
    i = 0
    while i < len(lines):
        if re.match(r"\s*function\s+\w+", lines[i]):
            depth, j, opened = 0, i, False
            while j < len(lines):
                depth += lines[j].count("{") - lines[j].count("}")
                opened = opened or "{" in lines[j]
                if opened and depth <= 0:
                    break
                j += 1
            start = i
            while start > 0 and lines[start - 1].strip().startswith(("///", "//", "/**", "*")):
                start -= 1
            if any("vm.skip(true)" in l for l in lines[i : j + 1]):
                for k in range(start, min(j + 1, len(lines))):
                    kinds[k] = "pending"
            i = j
        i += 1
    return kinds


def scan_citations(root):
    cites = []  # (id, path, line, kind)
    for p, rel in source_files(root):
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        if p.suffix == ".rs":
            kinds = rust_kinds(rel, lines)
        elif p.suffix == ".sol":
            kinds = sol_kinds(rel, lines)
        elif p.suffix == ".py":
            kinds = ["test"] * len(lines)
        else:
            kinds = ["code"] * len(lines)
        for n, l in enumerate(lines, 1):
            for m in CITE_RE.finditer(l):
                cites.append((m.group(1), rel, n, kinds[n - 1]))
    return cites


def check(root):
    errors = []
    defs, docs = parse_docs(root, errors)
    by_id = {}
    for i, path, n, kind in scan_citations(root):
        by_id.setdefault(i, set()).add(kind)
        if i not in defs:
            errors.append(f"{path}:{n}: [{i}] is not defined in docs/protocols/ or docs/security-model.md")
        elif defs[i]["struck"]:
            errors.append(f"{path}:{n}: [{i}] is struck through at {defs[i]['doc']}:{defs[i]['line']}")
    for i, d in defs.items():
        if d["done"] and not d["struck"] and not {"test", "pending"} & by_id.get(i, set()):
            errors.append(f"{d['doc']}:{d['line']}: [{i}] is in a section marked ✅ but no test cites it")
    return errors, defs, docs, by_id


def report(errors, defs, docs, by_id):
    out = ["# Requirement-ID coverage", ""]
    for doc in docs:
        ids = [i for i, d in defs.items() if d["doc"] == doc]
        live = [i for i in ids if not defs[i]["struck"]]
        k = lambda i: by_id.get(i, set())
        tested = [i for i in live if "test" in k(i)]
        pend = [i for i in live if "pending" in k(i) and "test" not in k(i)]
        cited = [i for i in live if k(i)]
        lacking = [i for i in live if defs[i]["done"] and not k(i) & {"test", "pending"}]
        out += [f"## {doc}", "",
                "| Defined | Struck | Cited | Tested | Pending only | Uncited | ✅ lacking tests |",
                "|---|---|---|---|---|---|---|",
                f"| {len(ids)} | {len(ids) - len(live)} | {len(cited)} | {len(tested)} | {len(pend)} "
                f"| {len(live) - len(cited)} | {len(lacking)} |", ""]
        if pend:
            out += ["Pending only: " + ", ".join(pend), ""]
        if lacking:
            out += ["✅ IDs lacking tests: " + ", ".join(lacking), ""]
    out += ["## Errors", ""] + ([f"- {e}" for e in errors] or ["None."]) + [""]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Requirement-ID coverage check (ADR-0064 section 1)")
    ap.add_argument("--root", default=".", type=Path, help="repo root (default: current directory)")
    ap.add_argument("--report", type=Path, help="also write the Markdown report to this file")
    a = ap.parse_args(argv)
    errors, defs, docs, by_id = check(a.root.resolve())
    text = report(errors, defs, docs, by_id)
    print(text)
    if a.report:
        a.report.write_text(text, encoding="utf-8")
    for e in errors:
        print(e, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

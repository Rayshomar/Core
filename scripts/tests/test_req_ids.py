"""Fixture tests of scripts/req-ids.py: each case builds a tiny fake repo and runs the check."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("req_ids", Path(__file__).parents[1] / "req-ids.py")
req_ids = importlib.util.module_from_spec(spec)
spec.loader.exec_module(req_ids)

DOC = """# Fake
> **Status:** {status} · **Scope:** fixture

## 1. Rules
- **[BS-01]** A MUST.
- **[BS-02]** Another MUST.
"""


def run(files, status="📐 Designed"):
    """Build a fake repo from {path: text} (+ a default doc) and return the error list."""
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        files = {"docs/protocols/fake.md": DOC.format(status=status), "docs/security-model.md": "# SM\n", **files}
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        return req_ids.check(root)


def messages(files, **kw):
    return "\n".join(run(files, **kw)[0])


TEST_FN = '/// [BS-0{n}]\n#[test]\nfn t() {{}}\n'


class ReqIds(unittest.TestCase):
    def test_clean_repo_passes(self):
        self.assertEqual(run({})[0], [])

    def test_unknown_id_fails(self):
        m = messages({"src/a.rs": "// ok\n/// [BS-99]\nfn f() {}\n"})
        self.assertIn("src/a.rs:2: [BS-99] is not defined", m)

    def test_struck_id_fails(self):
        doc = "# T\n> **Status:** 📐\n- ~~**[BS-01]** Gone, ADR-0099.~~\n- **[BS-03]** ~~Gone too~~\n- ~~**[BS-04]**~~\n"
        for n in (1, 3, 4):
            m = messages({"docs/protocols/fake.md": doc, "src/a.rs": f"/// [BS-0{n}]\n"})
            self.assertIn(f"[BS-0{n}] is struck through", m)

    def test_struck_id_uncited_passes(self):
        doc = "# T\n> **Status:** ✅\n- ~~**[BS-01]** Gone.~~\n"
        self.assertEqual(run({"docs/protocols/fake.md": doc})[0], [])

    def test_duplicate_definition_fails(self):
        doc = DOC.format(status="📐") + "- **[BS-01]** Again.\n"
        m = messages({"docs/protocols/fake.md": doc})
        self.assertIn("duplicate definition of [BS-01]", m)

    def test_done_section_uncited_fails(self):
        m = messages({}, status="✅ Implemented")
        self.assertIn("[BS-01] is in a section marked ✅", m)
        self.assertIn("[BS-02] is in a section marked ✅", m)

    def test_done_section_cited_only_in_code_fails(self):
        files = {"src/a.rs": "/// [BS-01] [BS-02]\nfn f() {}\n"}
        self.assertIn("[BS-01] is in a section marked ✅", messages(files, status="✅"))

    def test_done_section_with_test_citation_passes(self):
        files = {
            "src/a.rs": TEST_FN.format(n=1),
            "src/b.rs": "#[cfg(test)]\nmod tests {\n    /// [BS-02]\n    fn helper() {}\n}\n",
        }
        self.assertEqual(run(files, status="✅")[0], [])

    def test_tests_dir_and_solidity_test_count(self):
        files = {"cli/tests/e2e.rs": "// [BS-01]\n", "contracts/test/A.t.sol": "/// [BS-02]\nfunction test_a() public {}\n"}
        self.assertEqual(run(files, status="✅")[0], [])

    def test_no_chain_scenarios_count_as_tests(self):
        path = "scripts/no-chain/election.py"
        self.assertEqual(run({path: "# [BS-01] [BS-02]"}, status="✅")[0], [])
        self.assertIn("BS-99", messages({path: "# [BS-99]"}))

    def test_heading_marker_overrides_document_status(self):
        doc = "# T\n> **Status:** 📐\n## 1. Done ✅\n- **[BS-01]** x\n### 1.1 Sub\n- **[BS-02]** y\n## 2. Not\n- **[BS-03]** z\n"
        errors = run({"docs/protocols/fake.md": doc, "src/a.rs": "/// [BS-03]\n"})[0]
        self.assertEqual(len(errors), 2)  # BS-01 and, inherited from its ✅ parent, BS-02; not BS-03

    def test_planned_section_with_no_citation_passes(self):
        self.assertEqual(run({}, status="📐 since ADR-0070")[0], [])
        self.assertEqual(run({}, status="🚧 Partly")[0], [])

    def test_pending_counts_and_is_listed_separately(self):
        files = {
            "src/a.rs": '/// [BS-01]\n#[test]\n#[ignore = "pending #5"]\nfn t() {}\n',
            "contracts/test/A.t.sol": "/// [BS-02]\nfunction test_a() public {\n    vm.skip(true);\n}\n",
        }
        errors, defs, docs, by_id = run(files, status="✅")
        self.assertEqual(errors, [])
        self.assertEqual(by_id, {"BS-01": {"pending"}, "BS-02": {"pending"}})
        self.assertIn("Pending only: BS-01, BS-02", req_ids.report(errors, defs, docs, by_id))

    def test_ignored_dirs_are_not_scanned(self):
        files = {p: "/// [BS-99]\n" for p in
                 ("contracts/lib/forge-std/src/A.sol", "target/x/a.rs", "src/target/b.rs", "wasm-dist/m/a.rs",
                  "contracts/out/A.sol", "README.md", "docs/x.rs")}
        files["contracts/lib/forge-std/src/A.sol"] = "// [BS-99]\n"
        self.assertEqual(run(files)[0], [])

    def test_sql_comments_are_citations(self):
        files = {"db/migrations/1_a.up.sql": "COMMENT ON TABLE t IS 'x [BS-98]';\n"}
        self.assertIn("db/migrations/1_a.up.sql:1: [BS-98]", messages(files))

    def test_report_lists_each_document_with_counts(self):
        errors, defs, docs, by_id = run({})
        text = req_ids.report(errors, defs, docs, by_id)
        self.assertIn("## docs/protocols/fake.md", text)
        self.assertIn("| 2 | 0 | 0 | 0 | 0 | 2 | 0 |", text)


if __name__ == "__main__":
    unittest.main()

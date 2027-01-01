# Check the path lists with the same glob flags GitLab uses for rules:changes.
require "yaml"

ci = YAML.safe_load(File.read(".gitlab-ci.yml"), aliases: true)
jobs = ci.select { |name, job| !name.start_with?(".") && job.key?("script") }
paths = {}
jobs.each do |name, job|
  next if %w[req-ids tally-determinism fhe-test-long].include?(name)
  rules = job.fetch("rules")
  if name == "no-chain-e2e"
    schedule, *rules = rules
    raise name unless schedule == {"if" => '$CI_PIPELINE_SOURCE == "schedule" && $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'}
  end
  normal, branch, fallback = rules
  paths[name] = normal.fetch("changes")
  raise name unless branch.fetch("changes") == {"compare_to" => "refs/heads/$CI_DEFAULT_BRANCH", "paths" => paths[name]}
  raise name unless fallback == {"when" => "manual", "allow_failure" => true}
end
raise "main tally coverage" unless ci["fhe-test-long"]["rules"][0]["changes"] == paths["tally-platform"]

rust = %w[fmt clippy test]
cases = {
  "docs/overview.md" => [],
  "contracts/Design.md" => [],
  "contracts/src/Example.sol" => %w[foundry],
  "research/erc4337/vendor/v08/core/EntryPoint.sol" => %w[foundry],
  "cli/src/main.rs" => rust + %w[fhe-test],
  "src/logging.rs" => rust,
  "src/wasm.rs" => rust + %w[sqlx-check],
  "wasm/demo/release.mjs" => %w[wasm32],
  "src/workers/verifier.rs" => rust + %w[fhe-test sqlx-check],
  "tests/dkg_suite/ballots/client.rs" => rust + %w[fhe-test],
  "protocol/src/fhe.rs" => rust + %w[fhe-test wasm32 tally-platform],
  "wasm/signing/src/lib.rs" => rust + %w[wasm32],
  "wasm/signing/tests/browser.rs" => rust + %w[wasm32],
  "scripts/wasm-build.sh" => %w[wasm32],
  "scripts/wasm-ci.sh" => %w[wasm32],
  "scripts/wasm-pools.py" => %w[wasm32],
  "wasm/encryption/pool.js" => %w[wasm32],
  "wasm/encryption/tests/browser_proof.rs" => rust + %w[fhe-test wasm32],
  "wasm/encryption/tests/wasm/proof.js" => %w[test fhe-test wasm32],
  "wasm/encryption/src/lib.rs" => rust + %w[fhe-test wasm32],
  "db/migrations/1.up.sql" => %w[clippy test fhe-test sqlx-check],
  "test-vectors/merkle.json" => %w[clippy test fhe-test foundry],
  "test-vectors/tally-v1.json" => %w[clippy test fhe-test tally-platform],
  "deny.toml" => %w[deny],
  "scripts/release-features.sh" => %w[test release-features],
  "scripts/no-chain/election.py" => %w[no-chain-e2e],
  ".env.example" => %w[no-chain-e2e],
  "Cargo.lock" => paths.keys - %w[foundry no-chain-e2e],
  ".gitlab-ci.yml" => paths.keys - %w[no-chain-e2e]
}
flags = File::FNM_PATHNAME | File::FNM_DOTMATCH | File::FNM_EXTGLOB
cases.each do |file, expected|
  actual = paths.select { |_, globs| globs.any? { |glob| File.fnmatch?(glob, file, flags) } }.keys
  raise "#{file} selected #{actual}, expected #{expected}" unless actual.sort == expected.sort
end
puts "#{cases.size} CI path cases passed"

"""Demo 1. Drive the unmodified server and native parties with disposable test data."""

import json
import os
import secrets
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import artifacts


API = "http://127.0.0.1:4591"
OPERATOR = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"  # .env.example
TOKEN = secrets.token_hex(32)
PASSWORD = secrets.token_hex(24)
AUTHORITIES = ("a1", "a2")
VERIFIERS = ("s1", "s2")
VOTES = {"v1": "1", "v2": "0", "v3": "1"}
SHORT_WINDOW = 15  # Above the 10-second no-chain lower bound.


def api(path, body=None, method=None):
    request = Request(API + "/v1/" + path, method=method,
                      data=None if body is None else json.dumps(body).encode(),
                      headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=120) as response:
            return json.load(response)
    except HTTPError as error:
        raise RuntimeError(f"{path} returned {error.code}: {error.read()[:512]}") from error


def wait(description, check, seconds=600):
    print("Waiting for", description)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(2)
    raise TimeoutError(description)


def cli(*args, inputs=()):
    run = subprocess.run(
        ["rayshomar-cli", "--api", API, *args], check=True, timeout=1200,
        env={"PATH": os.environ["PATH"], "RAYSHOMAR_BOARD_TOKEN": TOKEN},
        input="".join(line + "\n" for line in inputs), text=True, stdout=subprocess.PIPE,
    )
    return json.loads(run.stdout)


def expect(actual, expected):
    if actual != expected:
        raise AssertionError(f"expected {expected!r}, got {actual!r}")


def transition(entry):
    # abi.encode(Transition) in protocol/src/board.rs. The CLI verifies the signed log.
    data = bytes.fromhex(entry["payload"][2:])
    def word(at):
        return int.from_bytes(data[at:at + 32], "big")
    base = word(0)
    reason = base + word(base + 32)
    return word(base), data[reason + 32:reason + 32 + word(reason)].decode()


def election(case, kubo):
    print(f"Running {case}")
    verifiers = [cli("keygen", "--kind", "secp256k1", "--key", key,
                     inputs=[PASSWORD])["credential"] for key in VERIFIERS]
    org = api("organizations", {"external_id": "demo-1"})
    now = int(time.time())
    created = api("elections", {
        **org, "external_id": case, "name": case, "target": "none",
        "ballot_type": "single_choice/v1", "revote_policy": "single",
        "ballot_params": {"candidates": 2, "allow_blank": False, "weighting": "none"},
        "storage_strategy": "calldata", "threshold": 3, "min_counted": 2,
        "verifier_set": verifiers, "attestations_required": 2,
        "start_at": now + 1800, "end_at": now + 3600,
        "dkg_round_secs": SHORT_WINDOW if case == "dkg_aborted" else 600,
        "attestation_window_secs": SHORT_WINDOW if case == "attestation_timeout" else 3600,
    })
    path = "elections/" + created["election_id"]
    attempt = created["attempt_id"]
    board = ["--attempt", attempt, "--operator", OPERATOR]
    audit = [*board, "--kubo", kubo]

    # [EL-02] [EL-04] [EL-05] Each CLI registers with its own one-use token.
    participants = [{"external_id": key, "role": "authority" if key in AUTHORITIES else "voter"}
                    for key in (*AUTHORITIES, *VOTES)]
    api(path + "/participants", {"participants": participants})
    for participant in participants:
        key = participant["external_id"]
        cli("keygen", "--key", key, "--role", participant["role"], "--kind", "p256",
            inputs=[PASSWORD])
        token = api(path + "/registration-tokens", participant)["token"]
        cli("register", "--key", key, inputs=[PASSWORD, token])

    # Keep automatic start away from registration, then freeze through the Main API.
    start = int(time.time()) + 20
    expect(api(path, {"start_at": start}, "PATCH")["state"], "ready")
    expect(api(path + "/start", {})["state"], "starting")
    entries = []

    def log():
        page = api(f"attempts/{attempt}/board?from_seq={len(entries)}")
        expect(page["test_election"], True)  # [DF-15]
        entries.extend(page["entries"])
        return entries

    def state(expected):
        current = api(path)["state"]
        if current in ("cancelled", "failed", "finished"):
            expect(current, expected)
        return current == expected

    def terminal(expected, action, reason):
        wait(expected, lambda: state(expected), 90)
        inspected = cli("inspect", *board)
        expect(inspected["phase"], expected)
        last = log()[-1]
        expect(last["entry_hash"], inspected["head"])
        expect(last["kind"], 9)
        expect(transition(last), (action, reason))
        expect([e["kind"] for e in entries if e["kind"] in (6, 7, 8)], [])
        print(f"PASS {case} at {inspected['head']}")

    if case == "cancelled":
        expect(api(path + "/cancel", {})["state"], "cancelled")
        return terminal("cancelled", 5, "")
    if case == "dkg_aborted":
        # [KG-12] Withhold round-zero approvals and let the real scheduler abort.
        return terminal("failed", 6, case)

    def authority(key, join):
        command = ["dkg", "join"] if join else ["decrypt"]
        result = cli(*command, *audit, "--key", key, "--state", key + ".agent",
                     inputs=[PASSWORD, "APPROVE"] if join else [PASSWORD])
        expect(result["status"], "keys_checked" if join else "partial_posted")

    # [KG-12] [KG-13] Both agents must participate before either can finish.
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda key: authority(key, True), AUTHORITIES))
    wait("open voting window", lambda: state("in_progress") and time.time() >= start)
    for key, choice in VOTES.items():
        receipt = cli("vote", *board, "--key", key, "--save", key + ".vote",
                      inputs=[PASSWORD, choice])
        Path(key + ".receipt").write_text(json.dumps(receipt))
    expect(api(path + "/stop", {})["state"], "stopped")
    wait("cipher tally", lambda: any(e["kind"] == 5 for e in log()), 1200)
    if case == "attestation_timeout":
        # [TD-04] Withhold the verifier quorum for a populated tally.
        return terminal("failed", 7, case)

    # [BS-02] [BS-20] [CO-22] Match each signed receipt and final verdict.
    for key in VOTES:
        check = cli("check-ballot", *board, "--receipt", key + ".receipt")
        expect(check["inclusion"], "included")
        expect(check["receipt_matches"], True)
        expect(check["status"], "verified")

    # [BT-15] [BT-16] [SM-18] Sign sequentially so each verifier sees a stable head.
    def attest(command):
        reports = []
        for key, address in zip(VERIFIERS, verifiers):
            print(command, key)
            report = cli(command, *audit, "--key", key, inputs=[PASSWORD])
            expect(report["attested_by"], address)
            expect(report["counted"], len(VOTES))
            reports.append(report)
        return reports

    tallies = attest("attest-tally")
    # [TD-11] [TD-12] [TD-13] Both agents wait for Core's first partial.
    for key in AUTHORITIES:
        authority(key, False)
    wait("three partial checks", lambda: sum(
        e["kind"] == 9 and transition(e)[0] == 8 for e in log()) == 3)
    results = attest("attest-result")
    wait("finished", lambda: state("finished"))
    # [SM-22] [DF-27] Public audit with no signing key or agent snapshot.
    final = cli("verify", *audit)
    expect(final["insecure_dev"], True)
    expect(final["valid_partials"], 3)
    expect(final["counts"], [1, 2])
    for report in tallies + results:
        expect(report["tally_hash"], final["tally_hash"])
    for report in results:
        expect(report["result_hash"], final["result_hash"])
    print("PASS finished", final)


def main():
    # Only the published test credentials, never the checkout's .env.
    example = dict(line.split("=", 1) for line in Path(".env.example").read_text().splitlines()
                   if line and not line.startswith("#"))
    with artifacts.serve() as store, tempfile.TemporaryDirectory() as tmp:
        kubo = f"http://127.0.0.1:{store.server_port}"
        env = dict(example, PATH=os.environ["PATH"], DATABASE_URL=os.environ["DATABASE_URL"],
                   RUN_MIGRATIONS="true", BIND_ADDR="127.0.0.1:4591", RUST_LOG="warn",
                   MAIN_API_TOKENS="demo:" + TOKEN, SCHEDULER_TICK_SECS="2",
                   DKG_BACKEND="insecure-dev/v1", DKG_IPFS_RPC=kubo)
        core = subprocess.Popen(["rayshomar-core"], env=env, cwd=tmp)
        try:
            def ready():
                if core.poll() is not None:
                    raise RuntimeError("Core-API exited during startup")
                try:
                    return api("ready")["status"] == "ready"
                except URLError:
                    return False
            wait("Core-API", ready, 60)
            for case in ("cancelled", "dkg_aborted", "attestation_timeout", "finished"):
                directory = Path(tmp, case)
                directory.mkdir()
                os.chdir(directory)
                election(case, kubo)
        finally:
            os.chdir("/")
            core.terminate()
            try:
                core.wait(timeout=10)
            except subprocess.TimeoutExpired:
                core.kill()
                core.wait()


if __name__ == "__main__":
    main()

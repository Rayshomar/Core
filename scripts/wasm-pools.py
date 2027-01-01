"""Build the two TFHE proof workers with the workspace compiler [CO-01]."""
import json
import os
from pathlib import Path
import shutil
import subprocess

TARGET = "wasm32-unknown-unknown"
DIST = Path("wasm-dist")
OUT = DIST / "encryption"
# wasm-bindgen's threaded ABI requires a shared memory and per-worker TLS.
FLAGS = ["-Ctarget-feature=+atomics,+bulk-memory,+mutable-globals",
         "-Clink-arg=--shared-memory", "-Clink-arg=--import-memory",
         "-Clink-arg=--max-memory=4294967296"]
FLAGS += ["-Clink-arg=--export=" + symbol for symbol in
          ("__wasm_init_tls", "__tls_size", "__tls_align", "__tls_base")]


def build(mode):
    cmd = ["cargo", "build", "--locked", "-p", "encryption", "--features", mode,
           "--target", TARGET, "--message-format=json-render-diagnostics",
           "--config", "profile.dev.package.encryption.opt-level=3",
           "--config", "profile.dev.package.protocol.opt-level=3"]
    env = os.environ.copy()
    if mode == "isolated":
        # Scope unstable build-std to this build. Keep the pinned rustc and
        # rebuild std with atomics rather than linking single-threaded std.
        env.update(RUSTC_BOOTSTRAP="1", RUSTFLAGS=" ".join(FLAGS))
        cmd += ["-Z", "build-std=panic_abort,std"]
    output = subprocess.check_output(cmd, env=env)
    messages = [json.loads(line) for line in output.splitlines()]
    wasm, = [name for m in messages if m["reason"] == "compiler-artifact"
             and m["target"]["name"] == "encryption" for name in m["filenames"]
             if name.endswith(".wasm")]
    subprocess.run(["wasm-bindgen", "--target", "web", "--out-dir", OUT / mode, wasm], check=True)


def install_helpers():
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform",
        TARGET, "--features", "encryption/coordinator"]))
    manifest, = [Path(p["manifest_path"]) for p in metadata["packages"] if p["name"] == "wasm-par-mq"]
    shutil.copyfile(manifest.parent / "js/coordinator.js", DIST / "coordinator.js")
    shutil.copyfile("wasm/encryption/pool.js", OUT / "pool.js")
    # Upstream expects a bundler to resolve the package-directory import.
    helper, = (OUT / "coordinator/snippets").glob("wasm-par-mq-*/js/worker_helpers.js")
    source = helper.read_text(encoding="utf-8")
    if 'import("../../..")' not in source:
        raise RuntimeError("Unexpected wasm-par-mq worker layout")
    helper.write_text(source.replace('import("../../..")', 'import("../../../encryption.js")'),
                      encoding="utf-8", newline="\n")


if __name__ == "__main__":
    build("coordinator")
    build("isolated")
    install_helpers()

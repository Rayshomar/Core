"""Exercise the public browser packages on two fresh local origins [CO-01]."""
import json
import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
from threading import Thread
import time
from urllib.request import Request, urlopen

DIST = Path(__file__).resolve().parents[4] / "wasm-dist"


class Handler(SimpleHTTPRequestHandler):
    extensions_map = {".js": "text/javascript", ".wasm": "application/wasm"}

    def do_GET(self):
        if self.path == "/fixture.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(self.server.fixture)
        elif self.path in ("/", "/proof.js", "/conformance.js"):
            self.directory = str(Path(__file__).resolve().parent)
            super().do_GET()
        else:
            super().do_GET()

    def end_headers(self):
        if self.server.isolated:
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        super().end_headers()

    def log_message(self, *args):
        pass


def run(browser, fixture, mode):
    handler = partial(Handler, directory=str(DIST))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.fixture = fixture
        server.isolated = mode == "isolated"
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser("/url", {"url": f"http://127.0.0.1:{server.server_port}/"})
            deadline = time.monotonic() + 600
            while time.monotonic() < deadline:
                result = browser("/execute/sync", {"script": "return window.result", "args": []})
                if result:
                    if "error" in result or result["mode"] != mode:
                        raise RuntimeError(result.get("error", "Wrong worker mode"))
                    print(mode, result["ms"], "ms proving,", result["total"], "ms total", file=sys.stderr)
                    return result["request"]
                time.sleep(0.5)
            stage = browser("/execute/sync", {"script": "return document.body.innerText", "args": []})
            raise TimeoutError(stage)
        finally:
            server.shutdown()


def main():
    fixture = sys.stdin.buffer.read()
    if os.getenv("PROOF_PAGE"):
        # Export only synthetic public inputs for running the same page on a phone.
        import shutil
        page = Path(os.environ["PROOF_PAGE"])
        shutil.copytree(DIST, page)
        for name in ("index.html", "proof.js", "conformance.js"):
            shutil.copyfile(Path(__file__).with_name(name), page / name)
        (page / "fixture.json").write_bytes(fixture)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    driver = subprocess.Popen([os.environ.get("DRIVER", "chromedriver"), f"--port={port}"],
                              stdout=sys.stderr)
    def post(path, obj):
        request = Request(f"http://127.0.0.1:{port}{path}", json.dumps(obj).encode(),
                          {"Content-Type": "application/json"})
        with urlopen(request, timeout=120) as response:
            return json.load(response)["value"]

    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                time.sleep(0.1)
        options = "ms:edgeOptions" if "edge" in driver.args[0] else "goog:chromeOptions"
        args = ["--headless", "--disable-dev-shm-usage"]
        if os.getenv("GITLAB_CI") and hasattr(os, "getuid") and os.getuid() == 0:
            args.append("--no-sandbox")
        session = post("/session", {"capabilities": {"alwaysMatch": {options: {"args": args}}}})
        base = "/session/" + session["sessionId"]
        browser = lambda path, obj: post(base + path, obj)
        try:
            print(json.dumps([run(browser, fixture, mode) for mode in ("isolated", "coordinator")]))
        finally:
            with urlopen(Request(f"http://127.0.0.1:{port}{base}", method="DELETE"), timeout=20):
                pass
    finally:
        driver.terminate()
        driver.wait(timeout=20)


if __name__ == "__main__":
    main()

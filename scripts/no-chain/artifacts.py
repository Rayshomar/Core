"""Loopback Kubo add/cat fixture for the public evaluation keys. No external peers."""

import base64
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, urlsplit


def serve():
    blobs = {}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_POST(self):
            url = urlsplit(self.path)
            if url.path == "/api/v0/add":
                # Core uploads one multipart file with curl. Keep binary bytes intact.
                size = int(self.headers.get("Content-Length", 0))
                if not 0 < size <= (256 << 20) + 4096:
                    return self.send_error(413)
                boundary = self.headers.get_boundary().encode()
                body = self.rfile.read(size)
                _, data = body.split(b"\r\n\r\n", 1)
                data = data.removesuffix(b"\r\n--" + boundary + b"--\r\n")
                # CIDv1, raw, sha2-256.
                raw = b"\x01\x55\x12\x20" + hashlib.sha256(data).digest()
                cid = "b" + base64.b32encode(raw).decode().lower().rstrip("=")
                blobs[cid] = data
                result = json.dumps({"Hash": cid}).encode()
            elif url.path == "/api/v0/cat":
                query = parse_qs(url.query)
                data = blobs.get(query["arg"][0])
                if data is None:
                    return self.send_error(404)
                result = data[:int(query["length"][0])]
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    return server

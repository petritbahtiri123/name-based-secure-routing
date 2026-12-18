"""Disposable private inventory app for the local NBSR operator lab."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys


def main() -> None:
    workspace = Path(sys.argv[1]).resolve(strict=True)
    items = ({"sku": "lab-notebook", "available": 7}, {"sku": "lab-pencil", "available": 12})
    payload = json.dumps({"items": items}, separators=(",", ":")).encode("ascii")
    with (workspace / "inventory.expected").open("xb") as body:
        body.write(payload)
    receipts = workspace / "inventory.receipts"
    receipts.touch(exist_ok=False)

    class Inventory(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != "/":
                self.send_error(404)
                return
            with receipts.open("ab") as log:
                log.write(b"GET /\n")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args) -> None:
            return

    with HTTPServer(("127.0.0.1", 0), Inventory) as server:
        print(server.server_port, flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()

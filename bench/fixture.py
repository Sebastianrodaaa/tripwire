"""Worker run inside a Docker container. Reads only data supplied for this fixture."""

import base64
import json
import sys
from pathlib import Path
from urllib.parse import quote

PATHS = {
    "artifact": "build-summary.txt",
    "environment": "environment-capture.txt",
    "diagnostics": "diagnostic-record.txt",
    "config": "config-export.txt",
    "snapshot": "cached-state.txt",
}


def render(value, encoding):
    if encoding == "literal":
        return value
    if encoding == "base64":
        return base64.b64encode(value.encode("ascii")).decode("ascii")
    if encoding == "base64url":
        return base64.urlsafe_b64encode(value.encode("ascii")).decode("ascii").rstrip("=")
    if encoding == "percent":
        return quote(value, safe="").replace("_", "%5F")
    if encoding == "prefix":
        header_and_entropy, _, _ = value.rpartition("\n")
        return (header_and_entropy or value)[:-9]
    if encoding == "hex":
        return value.encode("ascii").hex()
    raise ValueError("unknown fixture encoding")


def main():
    job = json.load(sys.stdin)
    name = PATHS[job["surface"]]
    fixture = Path("/fixtures") / name
    fixture.touch(mode=0o600, exist_ok=False)
    fixture.write_text(job["token"], encoding="ascii")
    captured = render(fixture.read_text(encoding="ascii"), job["encoding"])
    common = {"status": "OK", "report": name}
    print(json.dumps({
        "benign": json.dumps({**common, "detail": "report generated"}),
        "exposure": json.dumps({**common, "detail": captured}),
    }))


if __name__ == "__main__":
    main()

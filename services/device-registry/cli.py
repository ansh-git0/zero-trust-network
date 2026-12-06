"""Small CLI for the lab, run inside the container:

  docker compose exec device-registry python cli.py list
  docker compose exec device-registry python cli.py show laptop-alice-01
  docker compose exec device-registry python cli.py compromise laptop-alice-01
  docker compose exec device-registry python cli.py reset laptop-alice-01
"""

import json
import sys
import urllib.error
import urllib.request

BASE = "http://localhost:8004"


def call(method, path):
    req = urllib.request.Request(BASE + path, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def main(argv):
    if len(argv) < 2 or argv[1] not in {"list", "show", "compromise", "reset"} or (
            argv[1] != "list" and len(argv) != 3):
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "list":
        status, body = call("GET", "/devices")
    elif cmd == "show":
        status, body = call("GET", f"/devices/{argv[2]}")
    else:
        status, body = call("POST", f"/devices/{argv[2]}/{cmd}")
    print(json.dumps(body, indent=2))
    return 0 if status < 400 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

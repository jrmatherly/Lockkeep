"""Does a gateway image SERVE these Desktop keys, with these values? Boots the fixture desktop
block + KEYS_JSON and reads /user/bootstrap with a minted dev session JWT.

Usage (repo root, dev compose postgres up):
  PYTHONPATH=. SESSION_SECRET_KEY=x ADMIN_GROUP=y .venv/bin/python \
    scripts/desktop-parity/serve_check.py IMG KEYS_JSON
Exits 1 if the boot is refused, or any key is absent or served with another value.
"""
import base64
import hashlib
import hmac
import json
import sys
import time
import urllib.request
from pathlib import Path

import yaml
from census import DEV_CONFIG, JWT_SECRET, base_desktop, boot


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def fetch_bootstrap() -> dict:
    now = int(time.time())
    claims = {"sub": "serve-probe", "email": "probe@example.test", "groups": ["g"],
              "iss": yaml.safe_load(Path(DEV_CONFIG).read_text())["listen"]["public_url"],
              "aud": "claude-gateway", "iat": now, "exp": now + 3600}
    body = ".".join(_b64(json.dumps(x, separators=(",", ":")).encode())
                    for x in ({"alg": "HS256", "typ": "JWT"}, claims))
    sig = _b64(hmac.new(JWT_SECRET.encode(), body.encode(), hashlib.sha256).digest())
    time.sleep(1)
    req = urllib.request.Request("http://127.0.0.1:18093/user/bootstrap",
                                 headers={"authorization": f"Bearer {body}.{sig}"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def main() -> None:
    img, keys_path = sys.argv[1:3]
    want = json.loads(Path(keys_path).read_text())
    if not want:
        sys.exit("KEYS_JSON is empty: nothing to test")
    log, served = boot(img, {**base_desktop(), **want}, "parity-serve", fetch_bootstrap)
    if served is None:
        sys.exit("boot REFUSED:\n" + "\n".join(log.splitlines()[-20:]))
    absent = sorted(k for k in want if k not in served)
    # as JSON, because Python counts True and 1 as equal
    changed = sorted(k for k in want if k in served
                     and json.dumps(served[k], sort_keys=True)
                     != json.dumps(want[k], sort_keys=True))
    print(f"candidates {len(want)}, served {len(want) - len(absent)}, absent {absent}, "
          f"changed {changed}")
    sys.exit(1 if absent or changed else 0)


if __name__ == "__main__":
    main()

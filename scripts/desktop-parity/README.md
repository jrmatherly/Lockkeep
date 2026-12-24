# Check for new Desktop keys

Run this after you change the gateway version. It answers two questions: which vendor Desktop keys does the console
lack, and what does the gateway do with them? Needs the dev compose Postgres (`docker compose -f dev/docker-compose.yml up -d
postgres`). Output goes to `.out/desktop-parity-<date>/` unless you pass `--out`.

Run from the repo root, in this order:

```bash
D=.out/desktop-parity-$(date +%F); IMG=gateway-supervisor:local
docker build -t $IMG gateway
export PYTHONPATH=. SESSION_SECRET_KEY=x ADMIN_GROUP=y
python3 -I scripts/desktop-parity/extract_registry.py /Applications/Claude.app/Contents/Resources/app.asar
.venv/bin/python scripts/desktop-parity/census.py $IMG $D/registry.tsv > $D/census.tsv
.venv/bin/python scripts/desktop-parity/serve_check.py $IMG keys.json
```

`keys.json` is `{"key": value, ...}`: the keys you are about to adopt. `serve_check.py` exits 1 unless every key comes
back from `/user/bootstrap` with the same value.

`registry.tsv` columns: key, scopes, first version, self-hosted behaviour, title, `remote-disabled` (Desktop takes the
key from MDM only, so the census skips it), and the vendor's pending new name. The census prints pending renames of
permitted keys to stderr.

After adopting or dropping a key, regenerate `KEY_SECTION` in `app/control_plane/fleet_sections.py` with
`extract_registry.py ASAR --sections`, run with `.venv/bin/python` and the exports above.

Before adopting a key, also check three things the census can't:

- whether it's left out on purpose (see the comment above `_GROUP6_BOOL` in `app/control_plane/fleet.py`);
- whether `LANE_SETTABLE["desktop"]` in `app/control_plane/policy/merge.py` already owns it. The console refuses a key
  set in both places;
- `requiresUserConsent` in the registry (add the key to `USER_CONSENT_KEYS`).

The census reports most of the keys that are left out on purpose again on every run.

All three scripts exit non-zero when they had nothing to test.

Census verdicts:

| Verdict | Meaning |
|---|---|
| `ACCEPTED` | the gateway knows the key and took our value, with no warning |
| `WARNED` | it booted, but the gateway warned about the key. Read the reason: the key may be dead |
| `PASSTHROUGH` | the gateway doesn't know the key and sends it as written, so the console's check is the only one |
| `KNOWN-NEEDS-VALUE` | the gateway knows the key; the guessed value was empty |
| `REFUSED` | the gateway won't boot with it, for the reason given (a bad guess also lands here) |

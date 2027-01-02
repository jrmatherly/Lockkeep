# Guide for coding agents

A web console for the Claude apps gateway, and the image that runs the gateway. The project is public.

## The leak rule

**No real organization may be recognizable from this repository.** That covers files, file names, commit
messages, branch and tag names, test data and pull requests.

- Use `example.com` hosts, `Example` names, documentation IP ranges, and IDs that start with
  `00000000-0000-4000-8000-`. Never paste a value from a real deployment, not even in a test.
- `scripts/leak_check.py` refuses other hosts and IDs. Add to `scripts/leak_allow.txt` only a public vendor or
  standards host, with a comment that says whose it is.
- Never print the text that a check matched, and never commit with `--no-verify`.
- State a reason as a fact about the software. Leave out who decided it, when, and for whom.

## Layout

| Path | What it is |
|---|---|
| `app/main.py`, `app/gateway_client.py` | Sign-in, the spend pages, and the calls to the gateway |
| `app/control_plane/` | The versioned config: `routes.py` (pages), `internal_api.py` (supervisor and export), `store.py` (PostgreSQL) |
| `app/control_plane/model.py` | Import, render and check of a whole document |
| `app/control_plane/{catalog,mcp,fleet,site}.py`, `policy/` | One section of the document each |
| `app/control_plane/tiers.py` | The four tiers of settings: their values, choosing one for everybody, and comparing a version with them. Also the rows, which are MCP grants with settings for their group: their check and their render |
| `app/control_plane/device_files.py`, `app/device_scripts/` | The files that connect devices to the gateway, made from the active version. `docs/devices.md` is their guide |
| `app/control_plane/setup_routes.py` | The pages of the first setup, up to the sign-in that ends it, and of a repair that `SETUP_REOPEN` opens. The setup code opens them, because no admin can sign in |
| `app/control_plane/secret_files.py` | Pasted keys in `SECRETS_DIR`. A document holds only `${file:/secrets/…}` |
| `app/control_plane/secrets_routes.py` | The page that replaces a pasted key or deletes an old file |
| `app/control_plane/setup_document.py` | The answers of the first setup or of a repair, and the document that they become |
| `app/control_plane/setup_checks.py` | The checks of the first setup and of a repair that need the network |
| `app/control_plane/validate_gateway_config.py` | The check of the rendered text. It also runs alone, so it imports nothing from `app` |
| `gateway/supervisor.py` | Runs the gateway and tries new versions. Standard library only |
| `.github/workflows/release.yml` | Publishes the console image and a release from a tag `v<version>`, after the checks. Never publish the gateway image: it holds Anthropic's program |
| `kubernetes/` | The manifests for a cluster. `docs/kubernetes.md` is their guide |
| `install.sh`, `compose.yaml` | A new install with one command. `docs/setup.md` is its guide |

The `fleet` section of the document also has settings for the Office service, which isn't published yet.

## Commands

```bash
uv sync --all-groups
docker compose -f dev/docker-compose.yml up -d --wait postgres
CONTROL_PLANE_TEST_DATABASE_URL=postgresql://postgres:dev@localhost:5434/cp_test \
	.venv/bin/python -m pytest -q
uvx flake8 app gateway tests scripts
python3 scripts/leak_check.py --tree
```

**Only one pytest run at a time may use a database.** The tests empty its tables. A second run stops with a
message. To run several at once, give each its own database. Without the variable, pytest skips the database
tests, so read the count of skipped tests before you say that the suite passes. `tests/test_device_scripts.py` is
always skipped, except in CI on Windows: with `LOCKKEEP_TEST_REGISTRY=1` it changes the computer's policies.

After a change to how the settings of a group are rendered, or to `_effective` in the config check, run
`scripts/tiers-gatecheck.py`. It compares both with a real gateway.

`dev/README.md` describes the whole stack. After a change to the setup, run `dev/check_setup.py` against it, with an
empty database.

## Rules that the code depends on

1. The console holds no gateway credential. Every call uses the signed-in admin's own token.
2. Every config change is a version that one replica tries before the others get it. No page writes
   to the gateway's config directly.
3. A document never holds a secret, only a reference: `${NAME}`, or `${file:/path}` in the few fields that the
   validator lists. An error message never shows a value that somebody typed, because it ends up in a URL and
   in logs.
4. A refusal is for what is unsafe or can't work. A choice that is only less strict gets a warning.
5. The audit log records changes with the person who made them. Reads leave no record.
6. The console writes to one folder, `SECRETS_DIR`, and to none when that isn't set. One copy runs, because
   sign-ins in progress are in memory.
7. Before you add a key to `PERMITTED_POLICY_KEYS` in `fleet.py`, run `scripts/lane-bootgate.sh` to see whether
   the gateway accepts it. A new key also needs a release of the Office service, so say so in the pull request.
8. Ask before you add a dependency.
9. A route that changes something is never a GET. The check that refuses the forms of other sites skips GET.

Write the failing test first. Python lines have at most 99 characters.

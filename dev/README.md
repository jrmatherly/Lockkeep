# Run the whole stack on your machine

You will start a console, a gateway and a database, publish a config, and see what a device would get. You
need Docker, [uv](https://docs.astral.sh/uv/), and an internet connection. Run every command from the
repository root.

| Service | Address | What it is |
|---|---|---|
| `console` | `http://localhost:8090` | This project's web console |
| `gateway` | `http://localhost:8091` | The Claude apps gateway under the supervisor |
| `postgres` | `localhost:5434` | `claude_gateway` for the stack, `cp_test` for the tests |

The database lives in memory, so it is empty again after a stop. Every secret in `docker-compose.yml` is a
value for this stack only.

## Start it

```bash
uv sync --all-groups
docker compose -f dev/docker-compose.yml up --build -d
sleep 15
curl localhost:8090/healthz     # {"status":"ok"}
curl localhost:8091/readyz      # ready
```

Nothing is published yet, so the gateway starts from `dev/gateway.dev.yaml`. Its sign-in provider is
Google's public one, with a client that doesn't exist, because the gateway reads the provider's discovery
document when it starts. Everything below works without a sign-in.

## Act as an admin

This makes the session cookie that a sign-in would give you, and a helper that posts a form and prints
where the console sends you next.

```bash
COOKIE=$(.venv/bin/python - <<'EOF'
import base64, json, time
from itsdangerous import TimestampSigner
claims = {"sub": "local-demo", "email": "demo@example.com",
          "groups": ["00000000-0000-4000-8000-000000000005"]}
token = f"e30.{base64.urlsafe_b64encode(json.dumps(claims).encode()).decode()}.unsigned"
session = {"gateway_token": token, "gateway_token_expires_at": time.time() + 3600}
data = base64.b64encode(json.dumps(session).encode())
print(TimestampSigner("dev-session-secret-dev-session-secret").sign(data).decode())
EOF
)
post() { curl -s -o /dev/null -w '%{redirect_url}\n' -b "session=$COOKIE" "$@"; }
```

To see the pages, set a cookie named `session` with this value for `localhost:8090` in your browser's
developer tools. The configuration pages work. The spend pages show an error, because the gateway refuses
the token.

## Publish a version

```bash
post localhost:8090/config/import --data-urlencode yaml@dev/gateway.dev.yaml -d note=first
post -X POST "localhost:8090/config/policy/start?version=1"     # adds the recommended settings
post -X POST localhost:8090/config/versions/2/publish
docker compose -f dev/docker-compose.yml logs -f gateway
```

Within 10 seconds, the log shows `supervisor: canarying candidate v2`, and then the gateway starts again.
On `http://localhost:8090/config`, version 2 is `active`.

## See what a device gets

The gateway accepts a token that is signed with the stack's own secret. `iss` must be the `public_url` of
the config that the gateway runs.

```bash
TOKEN=$(uv run --quiet --no-project --with pyjwt python3 -c "
import jwt, time
now = int(time.time())
print(jwt.encode({'sub': 'u', 'email': 'demo@example.com', 'groups': ['engineering'],
	'iss': 'http://localhost:8091', 'aud': 'claude-gateway', 'iat': now, 'exp': now + 3600},
	'dev-jwt-secret-at-least-32-bytes-long-000'))")
curl -H "Authorization: Bearer $TOKEN" localhost:8091/managed/settings    # Claude Code
curl -H "Authorization: Bearer $TOKEN" localhost:8091/user/bootstrap      # Claude Desktop
```

## Watch a bad version fail

The console can't know every setting, so the gateway has the last word.

```bash
sed 's/ttl_hours: 8/ttl_hours: 8\n  not_a_setting: 1/; /^managed:/,$d' dev/gateway.dev.yaml |
	post localhost:8090/config/import --data-urlencode yaml@- -d note=broken
post -X POST localhost:8090/config/versions/3/publish
```

The log shows `supervisor: readiness failed; restoring previous config`. Version 3 is `failed`, its page
shows the gateway's own error, and version 2 stays active.

The console refuses other mistakes when you save. The same check runs from the command line:

```bash
.venv/bin/python scripts/validate-gateway-config.py dev/gateway.dev.yaml
```

It prints a line for each problem, and exits with 1 only for a refusal. Lines that start with `warning:`
don't stop a publish.

## Try an outage

**The console stops.** The gateway restarts from its last good config:

```bash
docker compose -f dev/docker-compose.yml stop console
docker compose -f dev/docker-compose.yml restart gateway
docker compose -f dev/docker-compose.yml logs --tail 40 gateway | grep last-good
docker compose -f dev/docker-compose.yml start console
```

**The database can't be reached.** The console stays up, says that it isn't ready, and connects again by
itself. Don't stop the database for this, because that empties it.

```bash
docker network disconnect dev_default dev-postgres-1
docker compose -f dev/docker-compose.yml restart console
sleep 15; curl localhost:8090/readyz      # {"ready":false,"reason":"PoolTimeout"}
docker network connect --alias postgres dev_default dev-postgres-1
sleep 20; curl localhost:8090/readyz      # {"ready":true}
```

## Export the versions to git

```bash
IMG=alpine/git@sha256:6f8eae2205a85c51106a9650e574a37fb1d5e4f645e5f6ea57cb57b9462cd4cf
docker volume create dev-export
docker run --rm -v dev-export:/repo --entrypoint sh $IMG \
	-c 'git init -q --bare -b main /repo && chown -R 65534 /repo'
docker run --rm --network dev_default --read-only --tmpfs /tmp --user 65534:65534 \
	-v "$PWD/scripts/export-job.sh:/export-job.sh:ro" -v dev-export:/repo \
	-e CONSOLE_URL=http://console:8080 -e REPO_URL=/repo \
	-e EXPORT_TOKEN=dev-export-token-dev-export-token-00000 \
	--entrypoint sh $IMG /export-job.sh       # export: 1 new version(s) pushed
docker run --rm --user 65534:65534 -v dev-export:/repo --entrypoint git $IMG -C /repo show --stat v2
docker volume rm dev-export
```

The script runs as user 65534 because `ssh` needs a user that exists in the image.

## Sign in for real

1. Register an OAuth client with your identity provider. Use `http://localhost:8091/oauth/callback` as its
   redirect address.
2. In `dev/gateway.dev.yaml`, set `issuer` and `client_id`.
3. Set `GATEWAY_OIDC_CLIENT_SECRET` in `docker-compose.yml`. Don't commit it.
4. Set your own group under `admin_groups`, and the same value as `ADMIN_GROUP`.
5. Start the stack again and open `http://localhost:8090`.

To send a request to a model, also set `base_url` and `GATEWAY_UPSTREAM_KEY`. Such requests cost money.

## Stop it

```bash
docker compose -f dev/docker-compose.yml down -v
```

## What to know about the gateway

- It starts only if the config is valid, the database answers, and the sign-in provider's discovery
  document can be read. It doesn't call a model provider when it starts.
- It creates its own tables in the database at every start. The console uses another schema,
  `control_plane`, so both can share one database.
- The `sha256` in its `config.load` log line isn't the hash of the file. Compare versions by the hash that
  the console shows.
- `scripts/lane-bootgate.sh dev-gateway <file>` starts it once with a config file and says whether it
  accepts the file. The stack must be running.

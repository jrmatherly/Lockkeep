# Run the whole stack on your machine

You will start a console, a gateway, a sign-in provider and a database, sign in, publish a config, and see
what a device would get. You need Docker, [uv](https://docs.astral.sh/uv/), and an internet connection. Run
every command from the repository root.

| Service | Address | What it is |
|---|---|---|
| `console` | `http://localhost:8090` | This project's web console |
| `gateway` | `http://localhost:8091` | The Claude apps gateway under the supervisor |
| `dex` | `http://localhost:5556/dex` | [Dex](https://github.com/dexidp/dex), the sign-in provider |
| `postgres` | `localhost:5434` | `claude_gateway` for the stack, `cp_test` for the tests |

The database lives in memory, so it is empty again after a stop. Every secret in `docker-compose.yml` is a
value for this stack only.

## Start it

```bash
uv sync --all-groups
docker compose -f dev/docker-compose.yml up --build -d
.venv/bin/python dev/check_signin.py
```

The script waits for the stack, signs in to the console and opens three pages. It prints a line for each
step, and exits with 0 only if every step passes.

Nothing is published yet, so the gateway starts from `dev/gateway.dev.yaml`.

## Sign in

Open `http://localhost:8090`, select **Sign in through the gateway**, and then **Open verification page**.
Compare the code and select **This matches my device — continue**. Dex doesn't ask for a password: it signs
everybody in as the same test person, in the group `authors`. That is an admin group in `docker-compose.yml`
(`ADMIN_GROUP`) and in `gateway.dev.yaml` (`admin_groups`).

To see what somebody else gets, start the console with another admin group. The script then stops at
`/not-authorized`. The last command puts the group back.

```bash
ADMIN_GROUP=Authors docker compose -f dev/docker-compose.yml up -d console
.venv/bin/python dev/check_signin.py      # FAILED land on the console: /not-authorized
docker compose -f dev/docker-compose.yml up -d console
```

## Publish a version

1. On **Gateway config**, paste the content of `dev/gateway.dev.yaml` and select **Save draft**. This is
   version 1.
2. On **Managed policy**, select **Start with recommended settings**. This is version 2.
3. On **Gateway config**, select **Publish** next to version 2.

Within 20 seconds, the gateway tries version 2 and starts again. Reload the page: version 2 is `active`, and
you are still signed in. The log says the same:

```bash
docker compose -f dev/docker-compose.yml logs gateway | grep canarying    # supervisor: canarying candidate v2
```

## See what a device gets

The gateway accepts a token that is signed with the stack's own secret. `iss` must be the `public_url` of
the config that the gateway runs.

```bash
TOKEN=$(uv run --quiet --no-project --with pyjwt python3 -c "
import jwt, time
now = int(time.time())
print(jwt.encode({'sub': 'u', 'email': 'demo@example.com', 'groups': ['authors'],
	'iss': 'http://localhost:8091', 'aud': 'claude-gateway', 'iat': now, 'exp': now + 3600},
	'dev-jwt-secret-at-least-32-bytes-long-000'))")
curl -H "Authorization: Bearer $TOKEN" localhost:8091/managed/settings    # Claude Code
curl -H "Authorization: Bearer $TOKEN" localhost:8091/user/bootstrap      # Claude Desktop
```

## Watch a bad version fail

The console can't know every setting, so the gateway has the last word. This prints the config with a setting
that doesn't exist, and without the `managed` block, which version 2 now has its own settings for:

```bash
sed 's/ttl_hours: 8/ttl_hours: 8\n  not_a_setting: 1/; /^managed:/,$d' dev/gateway.dev.yaml
```

On **Gateway config**, paste the output, select **Save draft**, and then **Publish** next to version 3. Reload
the page after 20 seconds. Version 3 is `failed`, its page shows the gateway's own error, and version 2 stays
active. The log shows `supervisor: readiness failed; restoring previous config`.

The console refuses other mistakes when you save. The same check runs from the command line:

```bash
.venv/bin/python scripts/validate-gateway-config.py dev/gateway.dev.yaml
```

It prints a line for each problem, and exits with 1 only for a refusal. Lines that start with `warning:`
don't stop a publish.

## Try an outage

**The console stops.** The gateway restarts from its last good config. Dex shares the gateway's network, so
restart both. The log can show one failed try, because the gateway starts a moment before Dex.

```bash
docker compose -f dev/docker-compose.yml stop console
docker compose -f dev/docker-compose.yml restart gateway dex
sleep 15
docker compose -f dev/docker-compose.yml logs --tail 40 gateway | grep last-good
curl localhost:8091/readyz      # ready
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

## Use your own sign-in provider

1. Register an OAuth client with your identity provider. Use `http://localhost:8091/oauth/callback` as its
   redirect address.
2. In `dev/gateway.dev.yaml`, set `issuer` and `client_id`, and set `client_secret` to
   `${OIDC_CLIENT_SECRET}`. Set your own group under `admin_groups`, and the `scopes` that your provider
   knows.
3. In a file outside this repository, set `OIDC_CLIENT_SECRET` to the client's secret and `ADMIN_GROUP` to
   your group, one `NAME=value` on each line.
4. Start again with an empty database, because a published version replaces `gateway.dev.yaml`:

```bash
ENV_FILE=~/lockkeep-dev.env      # your file
docker compose -f dev/docker-compose.yml down -v
docker compose --env-file "$ENV_FILE" -f dev/docker-compose.yml up --build -d
.venv/bin/python dev/check_signin.py --browser      # prints a link and waits for you to sign in
```

To send a request to a model, also set `base_url` in `gateway.dev.yaml` and `GATEWAY_UPSTREAM_KEY` in your
file, and add `--model claude-sonnet-5` to the script. Such requests cost money. `docker compose config` and
`docker inspect` print the values from your file.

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

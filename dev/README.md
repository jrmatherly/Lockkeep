# Run the whole stack on your machine

You will start a console, a gateway, a sign-in provider and a database, sign in, publish a config, and see
what a device would get. You need Docker, [uv](https://docs.astral.sh/uv/), and an internet connection. Run
every command from the repository root.

This stack is for work on Lockkeep. To install it, follow [Set up a new install](../docs/setup.md). The two use the
same ports, so stop the one before you start the other: `docker compose stop` for an install.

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
```

Nothing is published yet, so the gateway has no config and waits for the first version.

## Set it up

Open `http://localhost:8090`. The database is new, so every page leads to the setup. The setup code is
`dev-setup-code-0000`, from `SETUP_TOKEN` in `docker-compose.yml`. Answer the questions like this:

| Step | Answer |
|---|---|
| Organization | Any names. The gateway's address is `http://localhost:8091` |
| Sign-in | **Another provider**, with the issuer `http://localhost:5556/dex`, the client ID `example-client-id`, the scopes `openid profile email offline_access groups`, and the client secret `dev-client-secret` |
| People | The admin group is `authors`. Leave the second list blank |
| Model providers | **Anthropic**, with the address `https://models.example.com` and any key of 8 characters or more |
| Extras | Any tier, such as **Personal**. Keep the rest as it is |
| Keys | Nothing is missing. Select **Continue** |

After **Sign-in**, the page says that the console couldn't connect to the provider. That is right for this
stack: `localhost` is another place for the console's container. The gateway shares Dex's network, so it can
connect.

A pasted key goes to the volume `secrets`, which the gateway reads at `/secrets`.

On **Finish**, select **Start the gateway with these answers**. Within 20 seconds, the gateway runs with them.
This is version 1. Then select **Sign in to finish** and **Open verification page**, compare the code, and
select **This matches my device — continue**. Dex doesn't ask for a password: it signs everybody in as the same
test person, in the group `authors`. The console opens **Served models**, and the setup pages are gone. A test message
fails here with the gateway's `all upstreams failed`, because nothing answers at `https://models.example.com`.

A script gives the same answers on a new database, with two mistakes on the way. It then looks for the pasted keys
in the database and in the logs:

```bash
.venv/bin/python dev/check_setup.py
```

It chooses the tier **Personal**. To try another one, add its name to the command, such as `Regulated`. It prints a line
for each step, and exits with 0 only if every step passes. It makes three versions, so the numbers below are higher.

To see the mistakes yourself, enter the issuer `http://localhost:5556/dex/wrong` or the admin group
`Authors` first. **Finish** then says what to correct. Each new start makes another version.

## Sign in

Later, you sign in with **Sign in through the gateway** on `http://localhost:8090`. A script does the same, and
opens three pages:

```bash
.venv/bin/python dev/check_signin.py
```

It prints a line for each step, and exits with 0 only if every step passes.

## Open the setup again

A new value of `SETUP_REOPEN` opens the finished setup to repair the sign-in or to go back to an earlier version. The code is `dev-setup-code-0000` again:

```bash
SETUP_REOPEN=$(date +%F) docker compose -f dev/docker-compose.yml up -d console
```

Open `http://localhost:8090/setup`. Without the variable, the next `up` starts the console with an empty value.

## Publish a version

1. On **Managed policy**, change a setting and save it. This is version 2, because the setup made version 1.
2. On **Gateway config**, select **Publish** next to version 2.

Within 20 seconds, the gateway tries version 2 and starts again. Reload the page: version 2 is `active`,
and you are still signed in. The log says the same:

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
that doesn't exist, with the built-in models turned on, because the setup pinned two that this file doesn't list, and
without the `managed` block, which **Managed policy** has its own settings for:

```bash
sed 's/ttl_hours: 8/ttl_hours: 8\n  not_a_setting: 1/; s/builtin_models: false/builtin_models: true/; /^managed:/,$d' dev/gateway.dev.yaml
```

On **Gateway config**, paste the output, select **Save draft**, and then **Publish** next to the new version.
Reload the page after 20 seconds. The version is `failed`, its page shows the gateway's own error, and the
version before it stays active. The log shows `supervisor: readiness failed; restoring previous config`.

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
	--entrypoint sh $IMG /export-job.sh       # export: 2 new version(s) pushed
docker run --rm --user 65534:65534 -v dev-export:/repo --entrypoint git $IMG -C /repo show --stat v2
docker volume rm dev-export
```

The script runs as user 65534 because `ssh` needs a user that exists in the image.

## Use your own sign-in provider

1. Start again with an empty database, because a finished setup asks only for the sign-in and the admin group:

   ```bash
   docker compose -f dev/docker-compose.yml down -v
   docker compose -f dev/docker-compose.yml up --build -d
   ```

2. Go through the setup, and choose your provider on **Sign-in**. The page shows the address to register,
   `http://localhost:8091/oauth/callback`. Paste the client secret there, and enter your own group on
   **People**. Then sign in:

   ```bash
   .venv/bin/python dev/check_signin.py --browser      # prints a link and waits for you to sign in
   ```

To send a request to a model, also enter your provider's address and key on **Model providers**, and add
`--model claude-sonnet-5` to the script. Such requests cost money. The keys stay in the volume `secrets`
until `down -v` removes it.

## Stop it

```bash
docker compose -f dev/docker-compose.yml down -v
```

## What to know about the gateway

- It starts only if the config is valid, the database answers, and the sign-in provider's discovery
  document can be read. It doesn't call a model provider when it starts.
- It creates its own tables in the database when it starts. The console uses another schema,
  `control_plane`, so both can share one database.
- The `sha256` in its `config.load` log line isn't the hash of the file. Compare versions by the hash that
  the console shows.
- `scripts/lane-bootgate.sh dev-gateway <file>` starts it once with a config file and says whether it
  accepts the file. The stack must be running.
- `uv run --no-project --with pyjwt --with pyyaml scripts/tiers-gatecheck.py` compares what it serves to groups with
  settings of their own with what the config check expects, and who can reach a model. It needs the network and the
  database of the stack, and the internet.

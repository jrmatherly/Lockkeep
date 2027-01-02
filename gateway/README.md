# Gateway supervisor

This image runs the Claude apps gateway under `supervisor.py`. The gateway is `claude gateway`, a
closed program inside Anthropic's `claude` release. The supervisor gets `gateway.yaml` from the admin
console, tries a published version on one replica first, and restores the previous config if the new
one never becomes ready.

## Environment

| Variable | Required | Meaning |
|---|---|---|
| `CONTROL_PLANE_URL` | yes | The console's address inside the cluster, such as `http://console:8080` |
| `CONTROL_PLANE_TOKEN` | yes | The token for the supervisor routes under `/internal/config/`. Use the same value as in the console. The export routes refuse it. The supervisor starts the gateway without this variable, so `gateway.yaml` can't use it |
| `POD_NAME` | recommended | The name that the console shows for this replica. In Kubernetes, set it from `metadata.name`. Only lowercase letters, digits, `-` and `.`, with a letter or digit first and last. The console refuses any other name, and the replica then gets no config from it |
| `FALLBACK_CONFIG_PATH` | no | A mounted `gateway.yaml` for a first start. The supervisor uses it only when the console answers without a config and no last-good file works. See [Start-up](#start-up) |
| `LAST_GOOD_PATH` | no | Default `/tmp/last-good.yaml`. The last config that became ready. It must differ from `GATEWAY_CONFIG_PATH`. It survives a container restart, not a new pod |
| `POLL_SECONDS` | no | Default 30. The time between two polls of the console |
| `READY_TIMEOUT_SECONDS` | no | Default 60. The time that a config has to become ready. Together with `STOP_TIMEOUT_SECONDS`, at most 140 |
| `STOP_TIMEOUT_SECONDS` | no | Default 30. The time that the gateway has to stop. See [Stopping](#stopping) |
| `BOOT_RETRY_MAX_SECONDS` | no | Default 30. The longest wait between two attempts to get a first config |
| `GATEWAY_PORT` | no | Default 8080. The port that the supervisor checks for readiness |
| `GATEWAY_CONFIG_PATH` | no | Default `/tmp/gateway.yaml`. The file that the gateway reads |
| `CLAUDE_BIN` | no | Default `/usr/local/bin/claude` |
| Every `${NAME}` in your `gateway.yaml` | yes | The gateway fills these in. `grep -oE '\$\{\w+\}'` over the rendered config lists them |

Keep `POLL_SECONDS` at 30 if you raise these two times toward 140 together. The console marks a replica
as `stale` after 10 minutes without a poll, and a config that hangs can use most of that time.

## Behavior

### Start-up

The supervisor asks the console for the active version, writes it to `GATEWAY_CONFIG_PATH`, starts the
gateway and waits for `/readyz`. When it can't get a version, the log says what it does instead:

| The console | The supervisor |
|---|---|
| Can't be reached, or answers with a 5xx | Starts from the last-good file. Without one, it tries again until the console answers |
| Has no active version, or answers with a 4xx | Starts from the last-good file, then from `FALLBACK_CONFIG_PATH`. Without either, it tries the first version that you publish, and asks again until there is one |

While it tries again, the pod isn't ready, but it doesn't exit. A first version that never becomes ready is
reported as `failed` with the gateway's error output. The supervisor then stops that gateway and waits for
the next version that you publish. It does the same when somebody stops the try of the first version.
During the start, the log then says that the version `is not in use`.

When the active version never becomes ready, the supervisor asks for a candidate and tries it. So a corrected
version that you publish is used, even when no replica runs. If there is none, or it fails too, the supervisor
exits with the reason of the active version, and asks again when the container starts again. A fallback config that
never becomes ready also makes it exit with the reason. A last-good config that never becomes ready doesn't.

With two replicas, the one that can't start may be the one that tries your new version. A good version can then
end as `failed` with a reason from that replica. Check the replica's log, repair it, and publish again.

### Every poll

1. The supervisor restarts the gateway if it stopped.
2. It asks for a candidate. If the console offers one, it applies the candidate, waits until it is
   ready, and reports `ok` or the last 40 lines of the gateway's error output. After a failure it
   restores the previous config. A candidate with the text that already runs is `ok` without a restart, if
   the gateway is ready.
3. Without a candidate, it asks for the active version. If the content changed, it applies the version
   after a random wait of 0 to 20 seconds. If only the version number changed, it takes the new number
   without a restart.

A change to `site`, `fleet.mcp` or `fleet.inference` doesn't change `gateway.yaml`, so no gateway
restarts. A change to a `fleet.policy` key that the gateway serves does.

The supervisor remembers its verdict on a candidate until the console accepts the report. A lost report
is sent again, and the candidate isn't tried again. But if the gateway went back to another version meanwhile,
or isn't ready any more, `ok` doesn't count. The next time that the console offers the candidate, the supervisor
tries it again.

### Restarts and probes

A restart replaces the gateway process inside the container. The pod's `restartCount` stays 0, so use the
log or the **Gateway pods** table on the console's Gateway config page to see that a version arrived.

A config that the gateway refuses makes it exit in under a second. A config that hangs keeps `/healthz`
down for `READY_TIMEOUT_SECONDS`, plus up to `STOP_TIMEOUT_SECONDS` for the old gateway. It takes twice as long
if the previous config hangs too, or at start-up the candidate. Give the liveness probe enough failures to cover
that, or Kubernetes kills the pod in the middle of a try.

While a new pod waits for its first config, nothing answers on `/healthz`. Give it a startup probe that lasts as long
as somebody may need for the setup, or the liveness probe kills the waiting pod.
[`kubernetes/gateway.yaml`](../kubernetes/gateway.yaml) has both probes.

### Output

The gateway writes everything to stderr, including its JSON log lines. The supervisor passes it on and
writes its own lines, which start with `supervisor:`.

### Stopping

The supervisor passes SIGTERM to the gateway and kills it after `STOP_TIMEOUT_SECONDS`. This happens when the
container stops, and on each change of the config. An idle gateway stops at once. The gateway lets open requests
finish for up to 25 seconds, and cuts the rest.

To give long answers more time, raise these values together:

1. `CLAUDE_GATEWAY_DRAIN_TIMEOUT_MS`, the gateway's own limit, such as `60000`.
2. `STOP_TIMEOUT_SECONDS`, at least 5 seconds longer, such as `65`. The limit of 140 for the sum with
   `READY_TIMEOUT_SECONDS` keeps a try of a version shorter than the 5 minutes after which another replica may
   take it.
3. The time that the container gets, longer again: `terminationGracePeriodSeconds` on Kubernetes, which also has to
   cover the `preStop` command, or `stop_grace_period` in Docker Compose. Such as `75`.
4. On Kubernetes, the liveness probe, which has to last for twice the sum of both timeouts, plus 12 seconds. For
   these values, set its `failureThreshold` to `28`.

On Kubernetes, set them in a patch for the Deployment `gateway`, as in
[Write your settings](../docs/kubernetes.md#2-write-your-settings). With Docker Compose, `.env` doesn't reach the
gateway. Create the file `compose.override.yaml` beside `compose.yaml`, and run `./install.sh`:

```yaml
services:
  gateway:
    environment:
      CLAUDE_GATEWAY_DRAIN_TIMEOUT_MS: "60000"
      STOP_TIMEOUT_SECONDS: "65"
    stop_grace_period: 75s
```

While a gateway stops, it takes no new requests. So more time also means that a change of the config takes longer to
arrive. With one replica, nobody can start a request meanwhile.

### TLS

Gateway 2.1.358 warns at start when an upstream, a telemetry host or PostgreSQL "need[s] X25519 or P-256,
which a later release of the gateway may no longer offer". It still connects. If a server or proxy closes these
connections, set `CLAUDE_GATEWAY_KEY_EXCHANGES=X25519MLKEM768:X25519:P-256:P-384:MLKEM1024`, which is the
gateway's own advice. It changes a PostgreSQL connection only with `sslmode=verify-ca` or `sslmode=verify-full`. The
lasting fix is to turn on P-384 or X25519MLKEM768 on that host. For PostgreSQL 18 or later, add `secp384r1` to its
`ssl_groups`.

## Recovery

The log line `supervisor: no active version and no fallback` means that the console answers, but has no
config to give. The pod waits and isn't ready. On a new install, open the console and finish its
[setup](../docs/setup.md). The pod tries the version that the setup publishes, and needs no fallback file. If the
install had a config before:

1. **Check the token.** If the log shows `HTTP 401` or `HTTP 403`, the two `CONTROL_PLANE_TOKEN` values
   differ. Make them equal.
2. **Restore the database.** If the database was lost, restore it from a backup. It holds the config
   versions and the gateway's own tables.
3. **Go through the setup again.** Without a backup, start the console with a new, empty database, and restart
   the gateway, so that it makes its own tables again. A gateway with a last-good config keeps serving it
   meanwhile. The console opens its setup. The code is in its log or in `SETUP_TOKEN`. Enter the old addresses,
   the old admin group and the keys. On **Extras**, choose the tier that is nearest to your old settings.
   Untick **Also set up Claude Desktop** if the old config didn't let Claude Desktop in. Also untick it if you have
   an export with `fleet.json`, because **Fleet lane** imports files only into a version without its settings. Claude Desktop then can't use the
   gateway until you publish that import in step 4. Finish the setup by signing in.
   Spend limits and recorded spend are lost.
4. **Import an export.** If you have the git repository that `scripts/export-job.sh` writes, bring back the rest.
   It has one commit and one tag for each published version. Take the files from the last commit.
   1. If the folder in `SECRETS_DIR` was lost too, the `${file:/secrets/...}` names in `gateway.yaml` lead to no
      file. Replace them with the names in the version that the setup made.
   2. If `gateway.yaml` has `auto_include_builtin_models: false`, first clear **Model pins** on **Managed policy** and
      publish that version, because the setup can pin models that your list doesn't have.
      On **Gateway config**, paste `gateway.yaml` without its `managed:` block, and without each `groups` list under
      `upstreams` that you didn't write. The console writes these lists again when a row needs them. Select **Save
      draft**, then **Publish**.
   3. If the commit has `fleet.json`, split it into two files. `mcp.json` has `catalog` and `grants` from its `mcp`
      part, and `inference`. `policy.json` is its `policy` part. When the version from the step before is
      `active`, import both files on **Fleet lane** and publish the new draft. Don't select **Start with recommended
      settings** there: it adds the settings that the import needs to be missing.
   4. Compare the `managed:` block of the export with the YAML of the active version. On **Managed
      policy**, **MCP catalog** and **Who gets what**, enter what is missing, and remove what the export doesn't have.
      If the export has `cli:` where the YAML has `code:`, set **Where these settings apply** to **Terminal and
      editors**. `isLocalDevMcpEnabled` goes into **Lanes (raw)**.
   5. Start `scripts/export-job.sh` with a new repository. It refuses the old one, because the version numbers
      start again at 1.

The log line `undefined env var in config: CONTROL_PLANE_TOKEN` means that the config uses the supervisor's own
token. The supervisor keeps that variable from the gateway, even if it is set on the pod. In the config, use another
variable for that setting. If nobody can sign in, see [Go back to an earlier version](../docs/setup.md#go-back-to-an-earlier-version).

## Limits

Run at most two replicas. The replica that tried the candidate already runs it, so only one other replica
restarts. With three, two can restart at the same time.

## Build

```bash
docker build -t gateway-supervisor:local gateway
docker run --rm --read-only --tmpfs /tmp:rw --entrypoint /usr/local/bin/claude \
	gateway-supervisor:local --version          # 2.1.358 (Claude Code)
docker run --rm --read-only --tmpfs /tmp:rw gateway-supervisor:local
#   KeyError: 'CONTROL_PLANE_URL'
```

To use another release, change `CLAUDE_VERSION` in the Dockerfile, and repeat the tests that the comment
above it lists. The build checks the release's signed
manifest against the pinned key fingerprint, and the program against the manifest. `dev/README.md`
describes a local stack.

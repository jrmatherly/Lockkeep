# Publish a configuration

Every change goes through the same steps: save a draft, check it, publish it. One gateway replica tries the
new version first. The others take it only if that replica becomes ready.

## Publish

1. **Save a draft.** Use the page for your change. [Which configuration page to use](configuration-pages.md)
   helps you choose. For several changes at once, stay on the new draft and save again.
2. **Read the diff.** On **Gateway config**, open the version. The page compares it with the active version and
   lists its warnings. A change to `fleet.mcp`, `fleet.inference` or an **Office service only** key doesn't show
   in the diff. The page says when the details on **Site** differ, but not how.
3. **Select Publish.** Each replica restarts its gateway once, unless `gateway.yaml` stays the same.
   Requests that are open on a replica at that moment can be cut.
4. **Check the result** in the **Gateway pods** table. Every replica should show the new version. The pods
   themselves don't restart, so don't look for that.

| State | Meaning |
|---|---|
| `draft` | Saved, and used by nobody |
| `candidate` | One replica is trying it. **Cancel** makes it a draft again, and that replica returns to the active version. Without an active version, a replica that started from a file keeps the cancelled config until the next publish, and one that had no config stops its gateway and waits for the next version. Only one version can be a candidate |
| `active` | The replica became ready, and the others follow on their next poll |
| `failed` | The replica didn't become ready, and went back to its previous config if it had one. The version's page shows the gateway's own error. **Publish** tries the same version again |
| `superseded` | It was active before |

**`setup` in the history** is the first setup of the console. It publishes before anybody is an admin, so the
versions and changes that it made have this name and not a person's. The person is in the change
`setup_complete`: the first admin whom the gateway accepted. After that, only a signed-in admin can publish.

## Roll back

**Roll back to this** copies an old version and publishes the copy in the same way. It copies the whole
document, so it also brings back that version's policy, MCP servers, Desktop settings and site details. Open
the version and read its diff first.

The console checks the old version with its current rules. If it refuses, save a corrected draft instead.

## What the first replica can't tell you

Being ready means that the gateway started. Check these yourself after a publish that touches them:

- **`access_control`**: a wrong range locks people out, and the replica is still ready. Sign in from a
  computer on your users' network.
- **`oidc`**: sign in again, in a private window, before you sign out of the console.
- **`admin_groups`**: check the list before you publish. It counts as soon as the version is active, also for
  open sessions, so a list without your own group locks you out at once.
- **`upstreams`**: send a request to a model. The gateway doesn't call the provider when it starts.

## When people get the change

- **Claude Code** gets it the next time it fetches its settings.
- **Claude Desktop** keeps most of its settings until it restarts. `configRecheckIntervalMinutes` and
  `relaunchEnforcementHours` on Fleet lane decide how soon that is.
- **The Office service** picks up a new version on its next poll.
- Someone who uses neither the gateway nor the Office service gets none of it.

## Order of changes

**Update the software before you publish a setting that needs it.** If a replica's gateway doesn't know a key,
the version fails. Update the Office service first too. For the same reason, don't go back to an older image
while the active version needs the newer one.

## When something is down

| What | What happens |
|---|---|
| The console | The gateway keeps running. A replica that restarts uses its last good config |
| The console's database | If it goes away while the console runs, the configuration pages show the error, and the spend pages work. A console that starts without it doesn't know the admin groups, so it lets nobody in until it can connect. It tries every 15 seconds. Until then `/readyz` answers "not ready", `/setup` says that the database doesn't answer, and the log has the error |
| The gateway's database | The gateway isn't ready until the database is back |
| The console's database is new and empty | The console opens its setup, and nobody is an admin until the setup is finished. A gateway keeps its last good config, and a new pod waits for the first version that the setup publishes. To bring the old settings back, see [Recovery](../gateway/README.md#recovery) |

Back up the database. As a second copy, run `scripts/export-job.sh` on a schedule. It writes every published
version to a git repository.

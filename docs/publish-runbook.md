# Publish a configuration

Every change goes through the same steps: save a draft, check it, publish it. One gateway replica tries the
new version first. The others take it only if that replica becomes ready.

## Publish

1. **Save a draft.** Use the page for your change. [Which configuration page to use](configuration-pages.md)
   helps you choose. For several changes at once, stay on the new draft and save again.
2. **Read the diff.** On **Gateway config**, open the version. The page compares it with the active version and
   lists its warnings. A change to `fleet.mcp`, `fleet.inference` or a key under
   **Desktop through the Office service only** doesn't show in the diff. The page says when the settings
   on **Fleet lane** or the details on **Site** differ, but not how.
   One warning names [settings that can run programs on people's computers](configuration-pages.md#refusals-and-warnings).
   Check those programs before you publish.
3. **Select Publish.** Each replica restarts its gateway once, unless `gateway.yaml` stays the same.
   Requests that are open on a replica at that moment can be cut.
4. **Check the result** in the **Gateway pods** table. Every replica should show the new version and `active`,
   except one that is `stale`. The pods themselves don't restart, so don't look for that.
   Until every replica has switched, a Claude Code that starts can still get the old settings.
5. **Test the sign-in** if the console asks for it. See [Change the sign-in](#change-the-sign-in).

**The console refuses a version that would lock you out.** It compares your groups and your email address with the
version's own lists, for **Publish** and for **Roll back to this**:

| Setting | The rule |
|---|---|
| `admin.admin_groups` | It has one of your groups, and no `${NAME}` reference. Only the gateway knows the value of a reference, so write the group names out |
| `oidc.allowed_groups` | If the list is there, it has one of your groups. Otherwise the gateway refuses your next sign-in |
| `oidc.allowed_email_domains` | If the list is there, it has the domain of your email address. A subdomain is another domain. The console can't check this if your sign-in has no email address, or if the list has a `${NAME}` reference |

**It also refuses a version that needs a key file that is gone,** because the gateway couldn't start with it. The message
names the key. To correct it, open the version, select **Keys of this version**, and paste the key again. That makes a
new draft. Publish the draft, not the old version. Without `SECRETS_DIR`, the console can't check this.

| State | Meaning |
|---|---|
| `draft` | Saved, and used by nobody |
| `candidate` | One replica is trying it. **Stop the try** makes it a draft again, and that replica returns to the active version. Without an active version, a replica that started from a file keeps the config of the stopped try until the next publish, and one that had no config stops its gateway and waits for the next version. Only one version can be a candidate |
| `active` | The replica became ready, and the others follow on their next poll |
| `failed` | The replica didn't become ready, and went back to its previous config if it had one. The version's page shows the gateway's own error. **Publish** tries the same version again |
| `superseded` | It was active before |

**`setup` in the history** is the first setup of the console, or [a repair of the sign-in](setup.md#get-back-in). Both
publish without a signed-in admin, so the versions and changes that they made have this name and not a person's. The
person is in the change `setup_complete`: the admin whom the gateway accepted at the end. A version from a repair has
the note `setup reopened`, and one that went back to version N has `setup reopened: copy of vN` and the change
`rollback`. Every other publish needs a signed-in admin.

## Change the sign-in

After a publish that changes the `oidc` section or `listen.public_url`, every configuration page says that nobody has
signed in with the new settings yet. Your session still works, and it is your way back, so don't sign out.

1. Wait until **Gateway pods** shows the new version and `active` for every replica. Before that, a sign-in proves
   nothing. A replica is also `behind` when it shows the active version, but the console gave it another one and it
   hasn't said yet which one it runs. A `stale` one is probably gone and doesn't count, but at least one must be
   `active`. A try that begins during the sign-in makes it not count, even if somebody stops that try.
2. Select **Test sign-in**, and sign in. If it works, the message goes away. If it gives you none of the admin groups,
   or the gateway refuses you, you stay signed in as before, and the page says what happened. If the page says that
   the sign-in doesn't count yet, do what it says and test again.
3. If the test fails, select **Roll back to version N**. That is the last version whose sign-in worked. It
   [brings the whole old document back](#roll-back).

The message also goes away when another admin signs in. An install that has never recorded a sign-in shows no
message until an admin has signed in once.

**To move to another provider,** or to other admin groups:

1. For another provider, register the gateway there, and change the `oidc` section as [Set up your identity
   provider](console.md#set-up-your-identity-provider) describes.
2. In `admin.admin_groups`, list the old admin group and the new one together. If `oidc.allowed_groups` is there, add
   the new groups to it too, and keep the old ones. If `oidc.allowed_email_domains` is there and your email address
   changes, list both domains.
3. Import the config, and paste the client secret of a new provider. Publish the version, and test the sign-in as
   above. With a new provider, you now sign in there. If only `admin.admin_groups` changed, the console shows no
   message and no **Test sign-in**. Sign out and sign in again instead. The old group still lets you in, and your
   session then has the new group too.
4. Remove the old groups and the old domain from the lists, and publish again.

If every admin is locked out anyway, [open the setup again](setup.md#get-back-in).

## Roll back

**Roll back to this** copies an old version and publishes the copy in the same way. It copies the whole
document, so it also brings back that version's policy, MCP servers, Desktop settings and site details. Open
the version and read its diff first.

**A key that you replaced goes back too.** If the old version used another file for a key, the question before the roll
back names that key. If the old key isn't valid at the provider any more, requests to that provider fail after the roll
back. [Replace the key](configuration-pages.md#keys) in the old version instead: open it, and select **Keys of this
version**.

The console checks the old version with its current rules, also whether it would lock you out and
whether its key files are still there. If it refuses, the message names the setting and the rule. Save a corrected
draft instead.

## What the first replica can't tell you

Being ready means that the gateway started. Check these yourself after a publish that touches them:

- **`access_control`**: a wrong range locks people out, and the replica is still ready. Sign in from a
  computer on your users' network.
- **`oidc`**: a wrong client ID or a wrong secret still starts. [Test the sign-in](#change-the-sign-in) before you
  sign out of the console. The console compares `allowed_email_domains` and `allowed_groups` only with your own
  sign-in, so check them for everybody else.
- **`listen.public_url`**: the sign-in provider sends people back to this address, so it must know the new one. Test
  the sign-in here too.
- **`admin_groups`**: check the list before you publish. It counts as soon as the version is active, also for
  open sessions. The console makes sure that one of your own groups is in it, but not that the other admins are.
- **`upstreams`**: send a request to a model. The gateway doesn't call the provider when it starts.

## When people get the change

- **Claude Code** gets it when it starts, or within an hour in an open session. Some settings wait for the next start.
- **Somebody whose groups changed** at your sign-in provider gets another row of
  [Who gets what](configuration-pages.md#who-gets-what) only when the gateway next refreshes their sign-in, at most
  `session.ttl_hours` later. Claude Code then needs up to an hour more.
- **Somebody whose group you take out of `oidc.allowed_groups`,** and who is in none of the others, keeps working until
  that refresh. If a row
  [is less strict than the settings for everybody](configuration-pages.md#a-row-that-is-less-strict) in a setting that
  a group can't undo, the gateway refuses their requests to a model as soon as it runs the version.
- **Claude Desktop** keeps most of its settings until it restarts. `configRecheckIntervalMinutes` and
  `relaunchEnforcementHours` on Fleet lane decide how soon that is.
- **The Office service** picks up a new version on its next poll.
- Someone who uses neither the gateway nor the Office service gets none of it.

## Order of changes

**Update the software before you publish a setting that needs it.** If a replica's gateway doesn't know a key,
the version can fail. Update the Office service first too. For the same reason, don't go back to an older image
while the active version needs the newer one. After an update, an older image may also not work with the database:
[Update to a new version](setup.md#update-to-a-new-version) says how to go back.

## When something is down

| What | What happens |
|---|---|
| The console | The gateway keeps running. A replica that restarts uses its last good config |
| The console's database | If it goes away while the console runs, the configuration pages show the error, and the spend pages work. A console that starts without it doesn't know the admin groups, so it lets nobody in until it can connect. It tries every 15 seconds. Until then `/readyz` answers "not ready", `/setup` says that the database doesn't answer, and the log has the error |
| The gateway's database | The gateway isn't ready until the database is back. Anthropic's setting `store.readiness_grace_seconds` alone doesn't bridge the gap. The setup sets `enforcement.fail_closed_on_error` to `true`, so a gateway that can't read the spend refuses each request with status 429. To bridge it, set both: a grace period, and `fail_closed_on_error` to `false`. Requests then pass without a spend limit meanwhile |
| The console's database is new and empty | The console opens its setup, and nobody is an admin until the setup is finished. A gateway keeps its last good config, and a new pod waits for the first version that the setup publishes. To bring the old settings back, see [Recovery](../gateway/README.md#recovery) |

[Back up](setup.md#back-it-up) the database, the folder with the keys and `.env`. On Kubernetes, back up
[other things](kubernetes.md#back-it-up). To also keep every published
version in a git repository, run `scripts/export-job.sh` on a schedule. The comment at its top lists its variables.
The console needs its `EXPORT_TOKEN` as `CONTROL_PLANE_EXPORT_TOKEN`, a long random value of its own. In an install
with `compose.yaml`, add that variable to `.env` and run `./install.sh`.
The git repository holds no keys, so it doesn't replace the backup.

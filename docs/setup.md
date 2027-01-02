# Set up a new install

You will install Lockkeep on one computer, answer its questions in a browser, and sign in as an admin of a
working gateway.

The **gateway** is the Claude apps gateway, a server program from Anthropic. It stands between Claude on
people's computers and the company that runs the models for you. **Lockkeep** is the web console that sets the
gateway up and changes its settings later.

This guide uses Docker on one computer. For a cluster, see [Install on Kubernetes](kubernetes.md).

## Before you start

You need these things:

- **A computer with Docker.** On a Mac or a Windows PC, [Docker Desktop](https://docs.docker.com/get-started/get-docker/)
  has everything. On Linux, install Docker Engine with the Compose plugin. The commands below are for a Mac or
  Linux, and were tested on a Mac.
- **A sign-in provider.** This is the service that keeps your people's accounts, such as Microsoft Entra ID, Okta
  or Google Workspace. It must support OpenID Connect. You must be allowed to add an application there.
- **A group with you in it** at that provider. Its members will be the admins.
- **A model provider.** This is Anthropic, Amazon Bedrock, Google Cloud or Microsoft Foundry, with a key or a
  cloud role for it.

**Will other people use this gateway?** Then it needs an `https://` address, and it is less work to choose it
now. Read [Use an https address](#use-an-https-address) before you start step 2. To try Lockkeep alone, you
need no address of your own.

## 1. Start it

Get the code and run one command:

```bash
git clone --branch v0.2.0 https://github.com/jrmatherly/Lockkeep.git
cd Lockkeep
./install.sh
```

The first run downloads and builds everything, so it takes longer than a later one. At the end, it prints three
things:

- the console's address, `http://localhost:8090`
- the gateway's address, `http://localhost:8091`
- the setup code

If the command stops with a message, do what the message says and run `./install.sh` again. You can run it as
often as you like. It doesn't change your answers.

The command also creates the file `.env`, with random passwords for this install. Keep this file, and don't show
it to anybody.

## 2. Enter the setup code

Open `http://localhost:8090` and enter the setup code. The code shows that you may change this server.

If Lockkeep runs on another computer without a browser, run this command on your own computer. Use your user name
and the name of the other computer:

```bash
ssh -L 8090:127.0.0.1:8090 -L 8091:127.0.0.1:8091 you@server.example.com
```

The addresses in this guide then work on your computer, as long as the SSH connection is open.

You can stop at any time. The console keeps your answers, and you can go back to any step.

## 3. Organization

Enter a few names, and the gateway's address.

| Question | Answer |
|---|---|
| Display name | The name that people see |
| Short name | A short form of the name, such as `example`. It is only exported in `site.yaml` |
| DNS prefix | Your domain in reverse, such as `com.example`. Choose it once |
| Support contact | Optional. Where people get help, such as an address or a link |
| The gateway's address | `http://localhost:8091`, or your `https://` address for the gateway |

This is the address of the gateway, not the address of the page that you are looking at. Leave **Proxies in
front of the gateway** blank, unless you use an `https://` address.

## 4. Sign-in

Choose your sign-in provider. The page then has two parts.

First, open your provider's own admin page and add a web application for OpenID Connect. Many providers call it
a confidential client. Give it the redirect address that the setup page shows, which is
`http://localhost:8091/oauth/callback` if you kept the address from step 3.

Then copy what the provider gives you into the setup page: its address, the client ID and the client secret.
For Microsoft Entra ID, Keycloak and Pocket ID, [the provider guide](providers.md) lists each click.

| Provider | Its address | What to do about groups | Checked |
|---|---|---|---|
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | Add a groups claim to the application, or use App Roles. See [Microsoft Entra ID](providers.md#microsoft-entra-id) | Tested |
| Okta, org authorization server | Your Okta address, without a path | Allow your groups in the application's groups claim filter. Okta describes it in [Customize tokens with a groups claim](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/). Also see the note about Okta below | Untested |
| Okta, custom authorization server | Your Okta address and the server's path, such as `/oauth2/default` at the end | Have the server put `email` and `groups` in the ID token. The same page of Okta describes it. Also see the note about Okta below | Untested |
| Google Workspace | The page knows it | Google doesn't send groups. Create a service account with [domain-wide delegation](https://knowledge.workspace.google.com/admin/apps/control-api-access-with-domain-wide-delegation) for the scope that the page shows, and paste its key file. Also enter the email address of a Workspace administrator | Untested |
| Keycloak | The Keycloak address, followed by `/realms/<realm>` | Use roles. Turn on **Add to ID token** in the mapper for the roles. For realm roles, the groups claim is `/realm_access/roles`. See [Keycloak](providers.md#keycloak) | Tested |
| Pocket ID | The `APP_URL` of Pocket ID | Nothing. During sign-in, leave `groups` ticked. See [Pocket ID](providers.md#pocket-id) | Tested |
| Dex | Choose **Another provider**. The address is Dex's `issuer` | Enter the scopes `openid profile email offline_access groups` | Tested |
| Any other | Choose **Another provider**. The address is the part before `/.well-known/openid-configuration` | The provider must send `email` and the person's groups | Untested |

**Okta:** in the application's settings, also select **Refresh Token** as a grant type. The gateway uses it to renew
a sign-in without asking the person.

**What was tried.** [The provider guide](providers.md) has the details. The untested rows follow [Anthropic's
guide](https://code.claude.com/docs/en/claude-apps-gateway-deploy#identity-provider-setup) and the providers' own
documentation.

**The gateway refuses a person whose email the provider marks as not verified.** Keycloak and Pocket ID mark a new
person that way until you change it.

A provider that runs on the same computer can't have a `localhost` address here. The setup page says that such an
address works with `CLAUDE_GATEWAY_ALLOW_LOOPBACK=1`, but not in this install. The gateway runs in a container of
its own, and there `localhost` means the container. Use an `https://` address that the
container can reach.

After you save, the console checks the provider's address. A yellow message says what looks wrong. Your answer is
saved anyway, because the gateway may reach a server that the console can't.

## 5. People

Enter the group whose members may change settings. **You must be in this group,** or you can't finish the setup.

Write the group exactly as your provider sends it. Upper and lower case count.

| Provider | What to enter |
|---|---|
| Microsoft Entra ID, with a groups claim | The object ID of the group, such as `00000000-0000-4000-8000-000000000001` |
| Microsoft Entra ID, with App Roles | The value of the role, such as `lockkeep-admin` |
| Google Workspace | The email address of the group |
| Keycloak | The name of a role that you created, such as `lockkeep-admins` |
| Pocket ID | The **Name** of the group, not its **Friendly name** |
| Most others | The name of the group |

**Never enter a group or a role that everybody has.** Its members can change every setting of the gateway. In
Keycloak, every user of a realm has `default-roles-<realm>`, `offline_access` and `uma_authorization`.

**Who may use Claude** is optional. If you leave it blank, everybody who can sign in at your provider can use
Claude through this gateway.

## 6. Model providers

Choose who runs the models for you, and paste the key.

| Provider | What you need |
|---|---|
| Anthropic | An API key from the [Claude Console](https://platform.claude.com). Leave the address blank |
| A proxy that works like Anthropic's API | Choose **Anthropic**. Enter the proxy's `https://` address and its key |
| Amazon Bedrock | A region, and an access key or an AWS role. If nobody in your AWS account has used Claude yet, submit Anthropic's use case form in the Bedrock console first. Outside the US regions and in AWS GovCloud, add each model under **Models** |
| Google Cloud Agent Platform (Vertex AI) | A project ID and a region, and the key file of a service account or a role of the computer. The service account needs the role `roles/aiplatform.user`. First turn on the API `aiplatform.googleapis.com` in the project, and the Claude models in Model Garden |
| Microsoft Foundry | The resource name, and an API key or an Azure identity. Add each model under **Models**, with the name of your deployment |

You can add more than one provider. The gateway uses the first one, and goes to the next when it fails.

**The Haiku model.** Claude Code uses a Haiku model for small background tasks, such as session titles. If your provider
doesn't have it, they fail without an error, while the chat still works.

- If every provider is Anthropic's API or a proxy for it, the setup chooses `claude-haiku-5-5`.
- Otherwise Claude Code takes `claude-haiku-4-5`.

If your provider or proxy doesn't have that model, add the Haiku model that it has under **Models**, and the setup chooses
that one. Foundry, and Bedrock outside the US regions or in AWS GovCloud, always need this, because they use IDs of their
own. Enter Claude's own ID, such as `claude-haiku-4-5`, as the **Model ID**, and the provider's ID under **Its ID at** that
provider. The same works for Fable, where the setup chooses `claude-fable-5-2`.

**The setup's choice doesn't reach every client.** Claude Code in the Claude desktop app, or started from inside it, asks
for Haiku 4.5 and Fable 5 instead. This was tried with the variable that marks a session of the app, not in the app
itself. Your provider should have `claude-haiku-4-5` and `claude-fable-5` too. If it doesn't,
[offer only the models that it has](configuration-pages.md#offer-only-the-models-that-your-provider-has).

**What was tried.** Real answers from a model came back through a proxy that works like Anthropic's API. The other
rows follow [Anthropic's reference](https://code.claude.com/docs/en/claude-apps-gateway-config#upstreams), and
are untested here. After the setup, you can send a test message to see whether yours answers.

## 7. Extras and keys

**Extras** first asks for a **tier**, a set of settings that everybody starts with. You have to choose one:

| Tier | For | What people notice |
|---|---|---|
| Personal | One person, as at home | They can use auto mode, and add their own permission rules, hooks, MCP servers and plugins |
| Team | Small teams that trust each other | The same as Personal, but Claude also gets a first text with rules. In Claude Desktop, people can't add their own plugins |
| Company | Most companies | No auto mode. Claude Code ignores people's own permission rules and hooks, and runs only the MCP servers that you allow. In Claude Desktop, people can't add their own plugins or local MCP servers |
| Regulated | Regulated work | The same as Company, but Claude Code can't read files outside of the session's folder, and Claude Desktop's nonessential services are off |

A tier is a starting point. After the setup, you can change each setting on
[Managed policy](configuration-pages.md#managed-policy) and [Fleet lane](configuration-pages.md#fleet-lane), or choose
another tier on Managed policy. [Tiers](configuration-pages.md#tiers) lists the settings, and says what each tier costs.

**Company and Regulated also reach the Code tab of Claude Desktop,** if you set up Claude Desktop. Web search then turns
off in all of Claude Desktop. Give each device [its files](devices.md) before people use the Code tab. Without them, it
doesn't start, or starts without your settings and says nothing.

The other two settings are optional. Keep them as they are if you aren't sure.

**Keys** lists each key that is still missing, with a link to the step where you paste it. When nothing is
missing, select **Continue**.

A pasted key goes into a file that only the console and the gateway can read. It isn't in the database, and no
page shows it again.

## 8. Start the gateway and sign in

1. Check your answers, and select **Start the gateway with these answers**.
2. Wait until the page says **The gateway runs with your answers**. This usually takes less than a minute. If the
   gateway can't start, the page shows the reason. Correct the answer and start it again.
3. Select **Sign in to finish**, and then **Open verification page**. A new tab opens. If it replaces the page
   with the code, go back to the setup after step 5, and select **Sign in to finish** again. It goes on with the same
   code. If it shows another one, the first code has ended, so confirm the new one.
4. Check that both pages show the same code, and select **This matches my device — continue**.
5. Sign in with your own account.

The first tab continues by itself and opens **Served models**. You are signed in as an admin, and the setup pages
are gone.

If you aren't in the admin group, the page shows the groups from your sign-in beside the group that you entered, and
says what to correct. If the list says **None**, the gateway found no groups in your sign-in: the provider sent none,
or the groups claim on **Sign-in** is wrong. Don't enter a group from the list only because it is there. A group that
everybody has makes everybody an admin.

If your provider's own page shows an error, check the redirect address first. The provider must have exactly the
address that the **Sign-in** step shows.

If you come back from the provider and the gateway says that the sign-in could not be completed, the reason is in
the gateway's log:

```bash
docker compose logs gateway | grep "token exchange failed"
```

[The provider guide](providers.md) lists reasons for a failed sign-in with each of its three providers, and what to
correct.

## What to do next

**Send a test message.** The gateway doesn't call your model provider when it starts, so a wrong key shows only
now. On **Served models**, choose a model and select **Send a test message**. It costs a few tokens. The page shows
the start of the answer, or the gateway's own error. If a key is wrong, replace it on
[Keys](configuration-pages.md#keys). [Test a model](console.md#test-a-model) says more. Then select **Test every
model**, because Claude Code shows no error when the Haiku model that it uses in the background fails. If people use
the Claude desktop app, `claude-haiku-4-5` and `claude-fable-5` should answer too. For models that your provider
doesn't have, a failed test is normal. You can then
[offer only the models that it has](configuration-pages.md#offer-only-the-models-that-your-provider-has).

**Use Claude Code with it.** A sign-in through the gateway changes your Claude Code:

- Every [tier](configuration-pages.md#tiers) turns off the mode that skips all permission questions, and new sessions in a
  terminal start in Manual mode. Company and Regulated also block every MCP server that a person added. On
  [Managed policy](configuration-pages.md#managed-policy), you can change all three.
- Every tier runs shell commands in a sandbox on a Mac, on Linux and in WSL 2. Some commands, such as `git init`, can fail
  there. With Company and Regulated, commands in the sandbox run without asking, so Claude can change files in the
  session's folder. Claude Code may then ask you first to approve your organization's settings, and exits if you refuse.
- Windows outside of WSL 2 has no sandbox. There, every PowerShell command asks. With Company and Regulated, every Bash
  command asks too.
- The Code tab of Claude Desktop doesn't get the settings of Personal and Team for Claude Code until you
  [let your rules reach it](devices.md#let-your-rules-reach-the-code-tab). With Company and Regulated, it gets them on
  each device that has its files.
- [Shell commands and secret files](configuration-pages.md#shell-commands-and-secret-files) says what you can change there.
- Web search and Remote Control don't work through a gateway.
- Claude Code exits at its start while the gateway can't be reached.

So try it beside your usual setup first. In a terminal, choose another folder for the settings and the sign-in of Claude
Code. Your usual setup stays as it is:

```bash
export CLAUDE_CONFIG_DIR=~/.claude-gateway
mkdir -p "$CLAUDE_CONFIG_DIR"
```

Add these two settings to the file `settings.json` in that folder. If the gateway has an `https://` address, write that
one:

```json
{
  "forceLoginMethod": "gateway",
  "forceLoginGatewayUrl": "http://localhost:8091"
}
```

This needs Claude Code 2.1.295 or later, and `claude --version` shows yours. If an administrator manages the
settings of your computer, Claude Code ignores these two settings in your own file. The administrator then has to
set them.

Start Claude Code in the same terminal. With a new folder, it first asks for a text style, and then shows the gateway's
address. Press Enter there, and sign in. If you see the usual prompt instead, enter `/login` first. With an `https://`
address, Claude Code also shows the start of the certificate's fingerprint and asks whether you trust it. Then send a
message.

To use the gateway every day, put the two settings into `~/.claude/settings.json`. Open a new terminal, start Claude
Code, and enter `/login`, because each folder has its own sign-in. Anthropic describes how to
[set this for everybody](https://code.claude.com/docs/en/claude-apps-gateway#set-the-gateway-url). With an `https://`
address, the console makes the files for that from version 0.2 on: see [Connect devices to the gateway](devices.md).

**Offer Opus 5.6 and Sonnet 5.6.** The gateway refuses both until the model list has them. On **Model catalog**, add
`claude-opus-5-6` and `claude-sonnet-5-6`. If your provider has its own IDs, as Bedrock and Foundry do, fill those in. If
the list already had models, select **Make default** for Sonnet 5.6 and then for Opus 5.6, because newer models have to
come first. Claude Desktop then starts on the first row, and Claude Code from version 2.1.352 on the newest Opus in
the list. Then [publish](publish-runbook.md) the last draft.

**Set a spend limit** on **Spend limits**. [Sign in and manage spend](console.md) describes the pages.

**Change a setting later.** [Which configuration page to use](configuration-pages.md) helps you choose the page,
and [Publish a configuration](publish-runbook.md) describes how a change reaches the gateway. A new model provider also
needs its key: see [Add a key](configuration-pages.md#add-a-key). If a change ever locks out every admin, see
[Get back in](#get-back-in).

## Use an https address

Both addresses answer on this computer only. For other people, you need two names with HTTPS certificates, such
as `https://gateway.example.com` for the gateway and `https://lockkeep.example.com` for the console.

Install a reverse proxy, such as Caddy or nginx, on the same computer. It has to do this:

| Name | Pass requests on to |
|---|---|
| `https://gateway.example.com` | `http://127.0.0.1:8091` |
| `https://lockkeep.example.com` | `http://127.0.0.1:8090` |

**Keep both names inside your own network.** Claude Code refuses a gateway whose name leads to a public address,
except [in a block that you own](https://code.claude.com/docs/en/claude-apps-gateway#allow-a-gateway-on-public-address-space-you-own).
Whoever controls the console can change what runs on people's computers, so let only admins reach it.

**Use a certificate that lasts for months.** Claude Code remembers the gateway's exact certificate. After each renewal,
everybody has to enter `/login` again and accept the new one. With a certificate for a few days, people accept it
without a look. Before a renewal, send people the new fingerprint, as
[Anthropic describes](https://code.claude.com/docs/en/claude-apps-gateway#connect-developers).

### During the setup

1. Add a line with the console's address to `.env`:

   ```bash
   echo "PUBLIC_URL=https://lockkeep.example.com" >> .env
   ./install.sh
   ```

2. Open `https://lockkeep.example.com` from now on, not `http://localhost:8090`. On the old address, some browsers
   drop the console's cookie, and the setup code page comes back each time.
3. On **Organization**, enter the gateway's `https://` address. The redirect address on **Sign-in** changes with
   it, so register the new one at your provider.
4. In **Proxies in front of the gateway**, enter the address that this command prints:

   ```bash
   docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' lockkeep_default
   ```

   Without it, the gateway counts all people as one, and they share one limit on sign-ins. Your proxy must add each
   person's address to the `X-Forwarded-For` header. After a sign-in, `client_ip` in the gateway's log should be
   the person's own address. If it is another address than the one you entered, enter that one.

### After the setup

1. At your sign-in provider, add the new redirect address, `https://gateway.example.com/oauth/callback`.
2. In the console, open **Gateway config** and select the active version. Copy its YAML.
3. Paste it into the import box on **Gateway config**. Delete the `managed:` block, up to the next line that
   isn't indented. In the `listen:` block, change `public_url` and add `trusted_proxies`:

   ```yaml
   listen:
     host: 0.0.0.0
     port: 8080
     public_url: https://gateway.example.com
     trusted_proxies:
       - 192.0.2.1
   ```

   In place of `192.0.2.1`, write the address that the `docker network inspect` command
   [above](#during-the-setup) prints. The rules there apply here too. Then select **Save draft**.
4. Select **Publish** next to the new version, and wait until it is `active`.
5. The top of the page now says that nobody has signed in with the new version yet. Select **Test sign-in** there, and
   sign in. Go on only when this message is gone. If the sign-in fails, select **Roll back to version N**. The next step
   ends your session. After that, only [Go back to an earlier version](#go-back-to-an-earlier-version) can correct the
   gateway's address.
6. Add the line with `PUBLIC_URL` to `.env` and run `./install.sh`, as above.
7. Open `https://lockkeep.example.com` and sign in. Everybody has to sign in once more, because the gateway's
   address is a part of each sign-in.

## Get back in

A mistake in the sign-in, the admin group, the gateway's address or `access_control` can lock out every admin. You can
then open the setup again and repair it. You need nothing but access to the computer that runs Lockkeep.

1. In the folder `Lockkeep`, add a line with today's date to `.env`, and start Lockkeep again:

   ```bash
   echo "SETUP_REOPEN=$(date +%F)" >> .env
   ./install.sh
   ```

   If you repair it twice on one day, write another value, such as `2027-01-31-b`.
2. Open `http://localhost:8090/setup`, or `/setup` at your own address for the console. Enter the setup code, which
   the command prints. If `PUBLIC_URL` is an `https://` address, use Chrome or Firefox for the `localhost` address.
   In Safari, the page for the code comes back each time.
3. The page shows the sign-in and the admin group that the gateway uses now. Select **Change** next to what is
   wrong, correct it, and select **Start the gateway with these answers**. If the mistake was at your provider and
   you corrected it there, leave this step out. For another mistake,
   [go back to an earlier version](#go-back-to-an-earlier-version) instead.
4. Select **Sign in to finish**, and sign in as in [step 8](#8-start-the-gateway-and-sign-in). When the gateway
   accepts you as an admin, the pages close again, and the console opens **Effective spend**. With several gateway
   replicas, the button appears by itself when the console knows that each of them runs the version. A replica that is
   gone still counts for 10 minutes. Leave the tab with the sign-in code open until it continues by itself.

**A change on Sign-in or People leaves everything else as it is:** your model providers, keys, policies, spend limits
and old versions. People who are signed in keep working, except that the gateway restarts once. But if a row on **Who
gets what** [is less strict than the settings for everybody](configuration-pages.md#a-row-that-is-less-strict) in a
setting that a group can't undo, somebody who is in no group of the new **Who may use Claude** can't use a model any
more. Going back to an earlier version changes the whole config, but not the spend limits or the old versions. If it
changes the gateway's address, everybody has to sign in once more.

- An address on the same server keeps the client secret, unless you paste a new one. If the gateway signs in with a
  certificate, a client secret that you paste replaces it. A provider on another server needs its own secret. The last
  page names the settings that the new version leaves out because of that.
- **Leave out what this page doesn't ask for** on **Sign-in** is for a mistake in another setting of the sign-in, such
  as `allowed_email_domains`, `groups_jsonpath` or `discovery_url`. The page lists their names. If you tick the box,
  the new version has none of them, and you can add the right ones on **Gateway config** later. Without
  `allowed_email_domains`, more people can sign in. If you don't tick it, they stay. With a provider on another
  server, only `allowed_email_domains` stays.
- The pages take no `${NAME}` reference. If the client ID or a group is one, type its value.
- **An old group can stop the move to another provider.** While **Who may use Claude** has a list, each group in a
  policy or in a row on **Who gets what** must be in it, or the console refuses the version. Beside a row that needs
  the list (see the next point), so must each group of a `groups` list that you wrote under `upstreams`. Add the old
  group to **Who may use Claude** for now. Google takes only email addresses there, so leave the list blank instead.
  Everybody who can sign in at your provider can then use Claude. After the repair, replace the old group in the policy,
  the row or the upstream, and then correct the list.
- **A row on Who gets what can need the list.** If a row
  [is less strict than the settings for everybody](configuration-pages.md#a-row-that-is-less-strict) in a setting that a
  group can't undo, the console refuses a blank **Who may use Claude**, also if the active version has
  `allowed_email_domains`. If you can't fill in the list,
  [go back to an earlier version](#go-back-to-an-earlier-version) on **Finish**.
- **Pocket ID appears as Another provider,** because its address doesn't show which service it is. The settings are still
  the same. Keep the scopes, because they have `groups`. If you choose **Pocket ID** instead, the
  address and the client ID stay, and the setup sets the scopes. A groups claim of your own is then gone.
- The used value can stay in `.env`. Only a new value opens the setup again. Until somebody has finished the repair,
  each start opens it. Remove the value before you restore a database from before the repair, or it opens the setup once
  more.

Without `install.sh`, set `SETUP_REOPEN` on the console and restart it. The code is the value of `SETUP_TOKEN`, or
the console writes a new one to its log.

### Go back to an earlier version

**Sign-in** and **People** can't correct a wrong address of the gateway (`listen.public_url`) or a wrong range in
`access_control`, and both can stop the sign-in that ends the repair. They also can't correct another setting that the
console refuses, such as one that holds one of [the gateway's own secrets](configuration-pages.md#gateway-config). For
such a mistake, open **Finish** at the top of the setup pages. It lists the versions that ran before the active one:

1. Under **Go back to an earlier version**, choose the last version from before the mistake. If the list starts with
   the last one whose sign-in settings worked, it says so. That version can still have a wrong range in
   `access_control`. The list also has the last 10 versions that ran, with their dates and notes.
2. Select **Go back to version N** and confirm. The gateway tries a copy of that version, which gets a new number.
3. When the gateway runs it, sign in as in step 4 above. If that fails, go back to another version. If the gateway
   refuses the copy, it returns to the active version. If that one is right after all, because you corrected the
   mistake at your provider, you can sign in with it when **Sign in to finish** appears.

Everything in the config goes back to that version: also model providers, policies and the rows of **Who gets what**.
The question before it names the keys that go back to an older value. If the provider doesn't accept such a key any
more, it fails again: with an old client secret nobody can sign in, and with an old model key no model of that provider
answers. Paste a new client secret on **Sign-in** when the gateway has tried the copy. A change that you made on
**Sign-in** or **People** in this repair is dropped. You can make one again when the gateway has tried the copy.

The page says why it can't use a version: the file of a key is gone (see [Bring back a lost key
file](#bring-back-a-lost-key-file)), or the console refuses a setting that it allowed before. While a version of
another person waits for the gateway, going back is refused. Try again when the gateway has tried that version.

If no version in the list helps, an admin who is still signed in to the console can import a corrected config on
**Gateway config**. The configuration pages work without the gateway.

### Bring back a lost key file

A repair can't bring back a lost key file, for example after a restore without the folder with the keys. The setup
pages have no field for a model provider's key, and they show a missing file of the active version only after the
gateway tried to start without it. The gateway keeps running, but it can't start again. Its log then says
`ENOENT: no such file or directory, open '/secrets/...'`.

- **With a [backup](#back-it-up),** bring back the folder with the keys, and start the gateway again:

  ```bash
  docker compose run --rm --no-deps -T --user 10001:1000 console tar -C /secrets -xf - < ../lockkeep-backup/secrets.tar
  docker compose restart gateway
  ```

- **Without one,** or for a key that is newer than the backup, an admin who is still signed in to the console can paste
  the keys again. Open the active version on **Gateway config**, select **Keys of this version**, paste each key whose
  file is gone, and publish the last draft. The gateway tries it, although it can't start with the active version.
- **If nobody is signed in,** write the files yourself. List the files that the active version needs, and the files that
  are there. For an earlier version, write `WHERE id = 3` with its number in place of `WHERE state = 'active'`:

  ```bash
  docker compose exec -T postgres psql -U postgres -d claude_gateway -At -c \
    "SELECT DISTINCT found[1] FROM control_plane.config_versions,
     regexp_matches(rendered, '/secrets/([a-z0-9_]+[.][0-9a-f]{8})', 'g') AS found WHERE state = 'active'"
  docker compose exec -T console ls /secrets
  ```

  For each one that is missing, save the key alone in a file `key.txt`. If you don't have the old key any more, create a
  new one at the provider. Write the name from the list in place of `provider_anthropic_key.0123abcd`:

  ```bash
  test -s key.txt && docker compose exec -T console sh -c \
    'f=/secrets/provider_anthropic_key.0123abcd; umask 227; rm -f "$f"; cat > "$f"' < key.txt && rm key.txt
  ```

  If `key.txt` is still there afterwards, the key isn't saved yet. Often the file was empty. Correct it, and run the
  command again. Then run `docker compose restart gateway`, and sign in.

## Back it up

Three things belong to a backup: the database, the folder with the keys, and `.env`. **Protect the backup like
the keys themselves,** because it holds them.

```bash
(
  umask 077
  mkdir -p ../lockkeep-backup
  docker compose exec -T postgres pg_dump -U postgres -Fc claude_gateway > ../lockkeep-backup/database.dump
  docker compose exec -T console tar -C /secrets -cf - . > ../lockkeep-backup/secrets.tar
  cp .env ../lockkeep-backup/env
)
```

`umask 077` lets only you read the new files. The parentheses keep it away from the rest of your terminal session.

Then check that the backup is complete. This must list a file for each key that you pasted, and show
no error. If it prints nothing at all, a part is missing:

```bash
test -s ../lockkeep-backup/env &&
  docker compose exec -T postgres pg_restore -f - < ../lockkeep-backup/database.dump > /dev/null &&
  tar -tf ../lockkeep-backup/secrets.tar
```

The next backup replaces this one, even if it fails. To keep this one, rename the folder `lockkeep-backup`.

Keys that you replaced or no longer use stay as files in the folder with the keys, and so in each backup, until you
delete them on the page [Keys](configuration-pages.md#keys).

To bring it back into a new, empty install, start with the old `.env`:

```bash
cp ../lockkeep-backup/env .env
./install.sh
docker compose stop console gateway
docker compose exec -T postgres pg_restore -U postgres -d claude_gateway --clean --if-exists --single-transaction < ../lockkeep-backup/database.dump
docker compose run --rm --no-deps -T --user 10001:1000 console tar -C /secrets -xf - < ../lockkeep-backup/secrets.tar
./install.sh
```

If `pg_restore` shows an error, it changed nothing, and the install is still empty. Don't go on with the setup. The
backup is still in its folder.

If you lost the database and have no backup, see [Recovery](../gateway/README.md#recovery).

## Update to a new version

An update keeps `.env`, your keys and your data. `./install.sh` never changes a `.env` that exists. The database, the
folder with the keys and the gateway's last config are in Docker volumes, which an update doesn't delete.

1. [Back it up](#back-it-up). A new console or gateway can change the database when it starts, and an older one may not
   work with it afterwards. Then rename the folder to `lockkeep-backup-before-update`, so that a later backup
   doesn't replace it. Also write down the version that you have now, which `git describe --tags --always` prints.
2. Read the [release notes](https://github.com/jrmatherly/Lockkeep/releases) of each version after yours.
3. In the folder `Lockkeep`, get the new code, and build and start it. Write the newest version that isn't a
   pre-release in place of `v0.2.0`:

   ```bash
   git fetch --tags
   git checkout v0.2.0
   ./install.sh
   ```

The console doesn't answer for a few seconds while Docker replaces its container. The same goes for the gateway, if
the update changes it. When the new console starts, it makes each change to its tables that the database doesn't have
yet, before it answers. If such a change fails, the console doesn't become ready, and its log names the change.

**To go back to an older version, you need the backup from step 1.** You lose every change since that backup, also the
recorded spend.

1. If there is a newer folder `lockkeep-backup`, give it another name first. Then rename
   `lockkeep-backup-before-update` to `lockkeep-backup`, and [check the backup](#back-it-up) again.
2. Delete the install with `docker compose down -v`.
3. Get the older code with `git checkout` and the version that you wrote down.
4. Bring the backup back, as [Back it up](#back-it-up) describes.

On Kubernetes, follow [Update it](kubernetes.md#update-it) in the other guide.

## Stop or remove it

| To do this | Run this in the folder `Lockkeep` |
|---|---|
| Stop it | `docker compose stop` |
| Start it again | `./install.sh` |
| **Delete it with all its data and keys** | `docker compose down -v` |

After a restart of the computer, it starts by itself together with Docker.

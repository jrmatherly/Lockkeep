# Which configuration page to use

The console keeps one versioned document. Every save on a configuration page makes a new draft of that
document, and [publishing](publish-runbook.md) sends one draft to the gateway. The pages differ in which part
of the document they edit, and so in who gets the change.

## Who reads what

| Client | Reads | Pages that set it |
|---|---|---|
| Claude Code in a terminal or editor | The gateway's `/managed/settings` | Managed policy, and Who gets what for a group |
| Claude Desktop, signed in through the gateway | The gateway's `/user/bootstrap` | Fleet lane, MCP catalog, Who gets what, Model catalog, and the desktop rows of Managed policy |
| The Code tab of Claude Desktop, on a device with the [device files](devices.md) | Also `/managed/settings`, if you choose it under **Gateway lane** | Managed policy, and Who gets what for a group |
| Claude Desktop, pointed at the Office service | The Office service's `/cowork-bootstrap` | Fleet lane |
| The Claude add-in for Microsoft 365 | The Office service's `/bootstrap` | Fleet lane: MCP servers, grants and the gateway address |
| Every client that sends requests through the gateway | The gateway's `/v1/models` | Model catalog |
| The gateway itself | `gateway.yaml` | Gateway config, Model catalog, Keys |
| A managed Mac, Windows or Linux device | The [device files](devices.md) | Site: the display name, the DNS prefix and the choice of the download. Gateway config: the address |
| Nobody yet | `site.yaml`, in a download or an export | Site |

The Office service is `claude-office-bootstrap`. You need it only for the add-in, or for a Desktop that you
point at it. It isn't published yet.

## The document

| Section | What it holds | Page |
|---|---|---|
| `gateway` | Everything in `gateway.yaml` except `managed` | Gateway config, Model catalog for `models`, and Keys for a pasted key |
| `policy` | Claude Code settings, and what the gateway serves differently | Managed policy |
| `mcp` | MCP servers for Claude Desktop through the gateway in `catalog`, the rows of the groups in `grants`, and the servers for everybody in `everyone` | MCP catalog, Who gets what |
| `fleet` | Claude Desktop settings, and what the Office service needs | Fleet lane |
| `site` | The organization's own details | Site |

The console builds the `managed` block of `gateway.yaml` from `policy`, `mcp` and `fleet.policy`. It holds one policy
for each row of Who gets what, then one for everyone. Between them can be a policy that names everybody who can sign
in, and then each upstream gets a list of groups too, see [A row that is less strict](#a-row-that-is-less-strict). A
document without a `policy` section keeps the `managed` block that you imported.

## Site

This page holds the organization's details that no other section has a place for, and the files that connect
devices to the gateway. The gateway never gets these details.

| Field | Rule |
|---|---|
| Display name | Required. One line of printable characters, at most 64 |
| Short name | Required. Letters, digits and hyphens, at most 32, and not a hyphen first |
| DNS prefix | Required. Your domain in reverse, such as `com.example`. Lowercase, at most 100 characters |
| Support contact | Optional. One line of printable characters, at most 200 |

**Choose the DNS prefix once.** It names the profile on Macs. After a change, a Mac can keep the old profile
beside the new one until you remove the old one from your device manager. The short name is only exported in
`site.yaml`.

**Download the device files** gives a zip for Intune or another device manager: a profile for Macs, scripts for
Windows and a settings file for Linux. With them, Claude Code requires the sign-in of your gateway, and Claude
Desktop offers it. The files come from the active version, never from a draft. Download them again only after you
publish a change of the gateway's address, the display name or the DNS prefix. The page warns when the active version
doesn't let Claude Desktop in. [Fleet lane](#fleet-lane) says how to change that.
[Connect devices to the gateway](devices.md) says where each file goes. The page refuses an address that
devices can't use: it must start with `https://` and be plain ASCII, without a `${NAME}` reference, a `?` or a `#`.
A second download is for devices that may [use only this gateway](devices.md#allow-only-this-gateway).

**Download site.yaml** gives a file with these details, the gateway's address (`listen.public_url`) and the
deployment ID. The deployment ID is `deploymentOrganizationUuid` on Fleet lane. The file leaves out an address
or an ID that the version doesn't have.

A version's page says when its site details differ from the active version's.

## Gateway config

This page imports a `gateway.yaml`, lists the versions, and shows what each gateway replica runs. Use it for
settings that have no page of their own, such as `upstreams`, `oidc`, `admin` and `access_control`.
For the `oidc` settings of each identity provider, see
[Set up your identity provider](console.md#set-up-your-identity-provider). After a change there or of
`listen.public_url`, every configuration page asks for a
[test of the sign-in](publish-runbook.md#change-the-sign-in).

An import replaces the whole `gateway` section. The new draft keeps every other section of
the active version, or of the newest version when none is active. The message after the import names that
version and the sections.

If that version has a `policy` section, as every version that the setup makes, paste the YAML without its `managed`
block. The console builds that block from the other sections, and refuses an import that has it. Only when no version
is active, it takes the block, which then replaces the `policy` and `mcp` sections.

A version with settings in `fleet.policy` and no `policy` section gets a warning. The gateway then serves the `managed` block that you
imported, not the settings on Fleet lane.

A secret must be a `${NAME}` reference. The gateway fills it in from its environment. The console refuses a
literal secret, and a reference in text that reaches users or devices.

**The gateway's own secrets stay in the gateway.** A variable that `session.jwt_secret`, `store.postgres_url` or
`store.password` uses can't stand anywhere else, and neither can `${GATEWAY_JWT_SECRET}` or `${GATEWAY_POSTGRES_URL}`.
Otherwise, a provider's address or header could send them to another server. The console refuses
`${CONTROL_PLANE_TOKEN}` everywhere, because it belongs to the supervisor. Give each setting a variable of its own.

The console doesn't know what a variable holds. If you use other names for these secrets, they are protected only in a
version that uses them there. So use the two names above, don't put one secret into two variables, and remove a
variable from the gateway when your config no longer needs it.

Some fields can also take their whole value from a file:

- `oidc.client_secret`, and `api_key`, `aws_access_key_id` and `aws_secret_access_key` under an upstream's
  `auth`. Only a key that the console saved, or one that you [paste afterwards](#add-a-key), as
  `${file:/secrets/<name>.<8 hex digits>}`.
- `oidc.ca_cert_pem` and `oidc.client_assertion.certificate_pem`. Any mounted file, as `${file:/path}`.

## Keys

This page replaces a key that somebody pasted into the console: the client secret of the sign-in, or the key of a
model provider. The value goes into a new file in the folder `SECRETS_DIR`, and the new draft differs only in the name
of that file. No page shows a value. The list of changes on **Gateway config** names the person, the key and the file.

1. Create the new key at the provider. Keep the old one valid.
2. On **Keys**, paste the new value and select **Save as a new draft**. The page stays on the draft, so you can replace
   a second key in the same version. An AWS access key has two parts.
3. [Publish](publish-runbook.md#publish) the draft. After a new client secret, the console asks for a
   [test of the sign-in](publish-runbook.md#change-the-sign-in).
4. When the version is `active` and works, turn the old key off at the provider.

The page takes a key only over `https://` or on `localhost`. A key that the document takes from a variable can't be
replaced here. The page lists the variables. Change the value where the gateway gets it, and restart the gateway.
Without `SECRETS_DIR`, every key comes from there, also the key of a new provider.

**If more than one file has the same name,** as `provider_anthropic_key.0123abcd` and `provider_anthropic_key.4567cdef`
in an imported config, the page shows each file and replaces none of them. To replace one, write a new name in its
place, such as `another_name.00000000`, and go on as in [Add a key](#add-a-key).

**Saved files** lists each file with the versions that use it. You can delete a file unless one of these needs it:

- the active version or the candidate
- the last version that ran before the active one
- the last earlier version whose sign-in worked, which a [repair](setup.md#go-back-to-an-earlier-version) offers first
- a [setup that is open](setup.md#get-back-in)

A draft or an older version may lose its file. The page names these versions before you delete it. The console then
refuses to publish them or to roll back to them. To use such a version again, open it on **Gateway config**, select
**Keys of this version**, and paste the key again. That makes a new draft. Publish the draft, not the old version.

An imported config can write the path of a file in an unusual way, such as `/run/../secrets/NAME` or `secrets/NAME`.
**Saved files** still counts that use, so the rules above hold. But the page can't replace such a key, and the console
doesn't notice before a publish that its file is gone. Write the path as `/secrets/NAME`.

The path of a service account's file can also be a variable of the gateway, such as `/secrets/${NAME}`. The console can't
see which file that is. So **Saved files** doesn't count this use, and lets you delete the file.

### Add a key

A new model provider needs a key that the document doesn't have yet, and so does a new sign-in provider. Write the name
of a file that doesn't exist yet into the config, and then paste the key:

1. On **Gateway config**, open the active version. Copy its YAML and make your change. If the version has a `policy`
   section, leave out the `managed:` block. Otherwise keep the block, because it holds your policies.
2. In place of the key, write a name of your own and eight zeros. The name can have lowercase letters, digits and `_`,
   at most 40 characters:

   ```yaml
   upstreams:
     - name: second
       provider: anthropic
       auth:
         api_key: ${file:/secrets/provider_second_key.00000000}
   ```

   For a new sign-in provider, write `client_secret: ${file:/secrets/oidc_client_secret.00000000}`. Don't leave the old
   secret there, or the gateway would send it to the new provider.

   The JSON file of a Google service account takes the path alone, without `${file:}`:

   - Google as the sign-in provider needs two files: the client secret as above, and
     `service_account_json_path: /secrets/google_service_account.00000000` under `google_groups`.
   - Vertex takes `service_account_json: /secrets/provider_second_key.00000000` under `auth`.

   An AWS access key has two parts, `aws_access_key_id` and `aws_secret_access_key`. Give each part its own name. With
   one name for both, **Keys** shows a single field.
3. Import the YAML, open the new draft, and select **Keys of this version**. The page says that the file is gone.
4. Paste the key and select **Save as a new draft**. Then publish that draft.

## Model catalog

One row is one model. The first row is Claude Desktop's default. **Make default** moves a row to the top, but
a model that a user already picked stays picked, unless `alwaysStartWithDefaultModel` is on.

Each row has a field for each provider (an entry under `upstreams`), and **Save IDs** stores the fields of
that row together. Use a field when a provider has its own ID for the model, as Bedrock, Foundry and Vertex
often do. An ID can be any text without `[1m]`, and at least one field must have an ID. If all provider
fields are blank when you add a model, the first provider serves it under the model's own ID.

The gateway tries the providers in their order in `gateway.yaml` and moves on when one fails:

- It tries a Claude model that it knows on every provider that has a usual ID for it. A blank field means
  that usual ID, not "don't use this provider". Only a provider's own `models` or `groups` list rules the
  provider out.
- A model ID that it doesn't know goes only to the providers that have an ID.

To limit a provider to some models, import a `models` list for that provider on Gateway config.

A stored version may also have a row with the same ID and `[1m]` at the end. The page hides these rows, and
an edit changes them together with their model.

If you remove `claude-sonnet-5` while `auto_include_builtin_models` is `false`, the version gets a warning.
Until 2027-02-16, Claude Desktop's Auto mode can fall back to a built-in safety check, which uses that model by
default. Without `auto_include_builtin_models: false`, the gateway serves its built-in models too.

### An example with two providers

This part of a `gateway.yaml` has two providers and two models:

```yaml
upstreams:
  - name: direct
    provider: anthropic
    auth:
      api_key: ${LOCKKEEP_ANTHROPIC_KEY}
  - name: cloud
    provider: bedrock
    region: us-east-1
    auth: {}
models:
  - id: claude-sonnet-5
    label: Sonnet 5
    upstream_model:
      direct: claude-sonnet-5
  - id: reserved-sonnet
    label: Sonnet 5 (reserved)
    upstream_model:
      cloud: arn:aws:bedrock:us-east-1:111111111111:provisioned-model/abcdef
```

- Each key under `upstream_model` is the `name` of a provider. Without a `name`, a provider is named after
  its `provider`. Two providers of the same kind need different names.
- `claude-sonnet-5` is a Claude model that the gateway knows. A request for it goes to `direct` first and
  then to `cloud`. The row has no ID for `cloud`, so `cloud` gets Bedrock's usual ID for the model.
- `reserved-sonnet` is an ID that the gateway doesn't know. A request for it goes only to `cloud`, under the
  ID in the row. `direct` never gets it.

The gateway moves on to the next provider after a `5xx`, `429`, `401`, `403` or `404` answer, or a timeout.
It doesn't move on after another `4xx` answer, because the request itself is wrong. Anthropic lists the
exceptions under [`upstreams`](https://code.claude.com/docs/en/claude-apps-gateway-config#upstreams).

From version 2.1.352, Claude Code starts on the newest Opus in this list, and takes `sonnet` as the newest Sonnet. Both
count only rows with an ID that the gateway knows. Keep newer models first, or Claude Code can skip them. To choose other versions, use **Model pins** on Managed policy. Without a pin, Claude Code
takes `haiku` as Haiku 4.5 if the gateway serves it, as it does with its built-in models, and `fable` as Fable 5. It uses
`haiku` for small tasks in the background, and shows no error when they fail. So pin the versions that your providers
have, and check the pins after you add a provider. Claude Code in Claude Desktop ignores these pins.
[Offer only the models that your provider has](#offer-only-the-models-that-your-provider-has) says what to do.

A pin to a model that is neither in this list nor built into the gateway gets a warning, because each request for it
fails. Opus 5.6 and Sonnet 5.6 aren't built in, so
[add them here first](https://code.claude.com/docs/en/claude-apps-gateway-config#offer-a-later-opus-or-sonnet). While
`auto_include_builtin_models` is `false`, the console refuses a pin that isn't in this list.

### Offer only the models that your provider has

The gateway offers its built-in models beside the rows of this page. If none of your providers has one of them, each
request for it fails, and a background task fails without an error. In Claude Desktop, a pin doesn't prevent that,
because [variables from a policy can't choose the model there](https://code.claude.com/docs/en/desktop#managed-settings).
To prevent it, offer only your own list:

1. On **Managed policy**, look at **Model pins**. If a pin names a model that your provider doesn't have, choose one
   that it has, or clear all fields of that row. [Publish](publish-runbook.md) that version first. A version without a
   `policy` section has its pins in the `managed:` block, under `env`. Change them there in step 3.
2. On [Gateway config](#gateway-config), open the active version, copy its YAML and paste it into the import box. If the
   version has a `policy` section, as every version that the setup makes, delete the whole `managed:` block, because the
   console writes it. **Otherwise keep the block, or your policies are gone.**
3. Set `auto_include_builtin_models: false`, and list under `models` each model that your provider has, newer ones
   first. The list needs every pinned model, or the console refuses it. Include `claude-sonnet-5` for Auto mode if
   your provider has it:

   ```yaml
   auto_include_builtin_models: false
   models:
     - id: claude-opus-5-6
       upstream_model:
         anthropic: claude-opus-5-6
     - id: claude-sonnet-5
       upstream_model:
         anthropic: claude-sonnet-5
     - id: claude-haiku-5-5
       upstream_model:
         anthropic: claude-haiku-5-5
     - id: claude-fable-5-2
       upstream_model:
         anthropic: claude-fable-5-2
   ```

   `anthropic` is the `name` of your provider. The example is short. Its Haiku and Fable are the two models that the
   setup pins for Anthropic's API. **Also list the older models that your provider has,** such as Opus 4.8 and Opus 5.
   With Anthropic's own API, Claude Code can
   [move a flagged request to one of them](https://code.claude.com/docs/en/model-config#automatic-model-fallback).
   Whether it does so behind a gateway is untested here.

   The provider gets the ID under `upstream_model`. If it knows a model only by its dated ID, write that one there, such
   as `anthropic: claude-haiku-4-5-20251001`. The `id` can stay `claude-haiku-4-5`. In a test with gateway 2.1.358, it
   also matched requests for the dated ID.
4. Select **Save draft**, and publish the new version.

If the list has no Haiku 4.5, Claude Code from version 2.1.354 uses
[the newest Haiku in it](https://code.claude.com/docs/en/llm-gateway-protocol#requests-and-defaults-by-connection-method)
for background tasks. Versions 2.1.295 to 2.1.353 use the main model, which costs more.

**`fable` in Claude Desktop always means `claude-fable-5`.** If your provider has that model, add a row for it. Without
the row, each message fails with an error after somebody chooses `fable` there.

The gateway no longer adds a new model by itself. Add a row when you want to offer one.

## Managed policy

A version that began as an import, and not in the setup, has no `policy` section. **Start with recommended settings**
adds one to a draft, and `mcp` and `fleet` with it. **Model pins** for `haiku` and `fable` get the first such model in the
model list. Without one, they get the newest if the built-in models are on and every provider is Anthropic's API or a
proxy for it, without a `models` list of its own. Otherwise they stay blank. If the document has a
hand-written `managed` block, the button replaces it, so copy what you want to keep first.

**Tier**, at the top of the page, sets the most important settings in one step, see [Tiers](#tiers). The typed
sections cover the common edits. The sections marked **raw** take JSON, for the other settings that the console accepts.

- The **Permissions** rules reach Claude Code only, with one exception. A deny rule that is only a tool's name,
  such as `WebFetch`, also turns that tool off in Claude Desktop. Gateway lane can send all the rules to its Code tab.
- A file rule such as `Read(**/.env)` covers only the folders of the session. Start the path with `//` to cover the whole
  disk, as in `Read(//**/.env)`. A path that starts with `!` can't make an exception from a `//` rule, so
  `Read(//**/.env.*)` would block `.env.example` too. That is why the recommended settings keep Claude's file tools from
  `.env` on the whole disk, but from `.env.local` and similar files only in the folders of the session. They can't
  create or change a file that a `Read` rule covers. A shell command can still get around the rule, see
  [Shell commands and secret files](#shell-commands-and-secret-files). An existing version doesn't get `Read(//**/.env)` by
  itself: add it under **Permissions**, in **Never allow**.
- The recommended settings set `permissions.defaultMode` to `default`, so that new sessions in a terminal start in Manual
  mode. Without it, they
  [normally start in Auto mode](https://code.claude.com/docs/en/permission-modes#which-mode-a-session-starts-in). This
  isn't a lock: people can pick another mode. An existing version doesn't get it by itself: add it in
  **20-security (raw)**.
- A saved but empty **MCP allowlist** [blocks every MCP server](https://code.claude.com/docs/en/managed-mcp) that a user
  adds to Claude Code. Without a saved list, none is blocked. The box is blank in both cases, and the text below it says
  which one it is. While `allowManagedMcpServersOnly` is off, people can still allow a server in their own settings. To
  let them add servers without that step, remove `allowedMcpServers` in **30-mcp (raw)**, or choose the [tier](#tiers)
  Personal or Team. The typed box refuses to clear a list that has entries. The raw section allows it.
- **Gateway lane** sets values that the gateway serves instead of the ones above. **Where these settings apply** is for
  the whole page, but Claude Desktop never takes the model or the provider from here. With **Terminal, editors and Claude Desktop's Code tab**, the gateway gets the settings under `code`
  instead of `cli`. First [give the devices their files](devices.md#let-your-rules-reach-the-code-tab), because on a
  device without them the Code tab doesn't start, or starts without your rules. WebSearch turns off in Claude Desktop.
- **Base settings (raw)** has four keys without a field: `parentSettingsBehavior`, `requiredMaximumVersion`,
  `cleanupPeriodDays` and `wslInheritsWindowsSettings`. The last one works only in the exported files on Windows.
  Claude Code [ignores it from a gateway](https://code.claude.com/docs/en/claude-apps-gateway-config#managed).
- Desktop rows under **Lanes (raw)** need a `fleet` section. A key can't be set both there and on Fleet lane.

These settings lock Claude Code down. Apart from three keys of `sandbox`, they have no field, so add them to the raw
section in the table, or choose a [tier](#tiers) that has them. Only `sandbox` is in the recommended settings.

| Setting | Section | What it does |
|---|---|---|
| [`disableAutoMode`](https://code.claude.com/docs/en/settings-reference#disableautomode) | 20-security | `"disable"` removes auto mode from Claude Code. For Claude Desktop, also set `autoModeEnabled` to `false` on Fleet lane |
| [`allowManagedPermissionRulesOnly`](https://code.claude.com/docs/en/settings-reference#allowmanagedpermissionrulesonly) | 20-security | `true` ignores the permission rules in people's own files and in projects, also their `deny` rules. Copy the ones that you rely on into **Permissions** first. If these settings reach Claude Desktop's Code tab, it may ask "Allow Claude to update its plan?" or "Allow Claude to wrap up the turn?". To stop that, turn on **Claude Desktop's own tools run without asking** under [Shell commands and secret files](#shell-commands-and-secret-files) |
| [`allowManagedHooksOnly`](https://code.claude.com/docs/en/settings-reference#allowmanagedhooksonly) | 20-security | `true` blocks the hooks of people, projects and most plugins. The `/goal` command stops working too |
| [`sandbox`](https://code.claude.com/docs/en/settings-reference#sandbox) | 20-security | Limits what shell commands can read, change and connect to. The gateway checks what is inside when a replica tries the version |
| [`disableSideloadFlags`](https://code.claude.com/docs/en/settings-reference#disablesideloadflags) | 30-mcp | `true` refuses the flags that load a plugin, an agent or an MCP server for one run |
| [`cleanupPeriodDays`](https://code.claude.com/docs/en/settings-reference#cleanupperioddays) | Base settings | Claude Code deletes older sessions **without a message**, [also those of Claude Desktop's Code tab](https://code.claude.com/docs/en/claude-directory#code-tab-transcript-retention). The number is at least 1. Without this key, it deletes its own sessions after 30 days and keeps those of the Code tab |

**The sandbox doesn't run on Windows outside of WSL 2.** The version page warns about it when the gateway serves the
setting. With `failIfUnavailable`, which the recommended settings leave out, Claude Code
[doesn't start there](https://code.claude.com/docs/en/sandbox-admin-config), and on Linux and in WSL 2 it doesn't start
without the packages `bubblewrap` and `socat`. Without `failIfUnavailable`, commands run without the sandbox, and most
PowerShell commands don't run if `allowUnsandboxedCommands` is `false`. The version page also warns when sandboxed
commands run without asking, because Claude can then change files in the session's folder, and read any file that no
`Read` rule covers, without a question.

If the version has a `fleet` section, the websites in `network.allowedDomains` also become the allowed websites of chats,
tasks and the Code tab's sandbox [in Claude Desktop](https://claude.com/docs/third-party/claude-desktop/configuration#allowedegresshosts).
To use another list there, set `coworkEgressAllowedHosts` on Fleet lane.

A version's page has a link that downloads the settings as files.

### Tiers

A tier is a set of settings, here for everybody. [Who gets what](#who-gets-what) gives one to a group. It is a starting
point: after you choose one, you can change every setting on this page and on [Fleet lane](#fleet-lane). Choosing a tier
saves a draft, and nothing reaches a device before you publish it. A new install gets its first tier in the
[setup](setup.md#7-extras-and-keys). The page lists what each tier would change, without the values. It calls a version
**Custom** if its settings fit no tier. The recommended settings fit none. They allow auto mode, as Personal and Team do,
but block the MCP servers that people add, as Company and Regulated do.

| Setting | Personal | Team | Company | Regulated |
|---|---|---|---|---|
| For | One person, as at home | Small teams that trust each other | Most companies | Regulated work |
| [Shell commands](#shell-commands-and-secret-files) | **Sandbox** | **Sandbox** | **Sandbox, fewer questions** | **Sandbox, fewer questions** |
| **Only admins exclude commands from the sandbox** | On | On | On | On |
| **Claude can't read outside of the session's folder** | Off | Off | Off | On |
| Auto mode: `disableAutoMode`, and `autoModeEnabled` in Claude Desktop | Allowed, in Claude Desktop only in the Code tab | The same | Off | Off |
| New sessions in a terminal and in the Code tab start in Manual mode: `permissions.defaultMode`, and `codeDefaultPermissionMode` in Claude Desktop | Yes | Yes | Yes | Yes |
| People's own permission rules: `allowManagedPermissionRulesOnly` | Count | Count | Ignored | Ignored |
| People's own hooks: `allowManagedHooksOnly` | Run | Run | Blocked | Blocked |
| People's own MCP servers in Claude Code: `allowManagedMcpServersOnly` and **MCP allowlist** | Allowed | Allowed | Only the servers in your list | Only the servers in your list |
| Local MCP servers in Claude Desktop: `isLocalDevMcpEnabled` | Allowed | Allowed | Off | Off |
| People's own plugins in Claude Desktop: `userPluginMarketplacesEnabled` and `userPluginUploadsEnabled` | Allowed | Off | Off | Off |
| Desktop extensions: `isDesktopExtensionEnabled` | Not set, which means off | The same | The same | The same |
| Nonessential services of Claude Desktop: `disableNonessentialServices` | On | On | On | Off |
| A downloaded update of Claude Desktop installs after: `autoUpdaterEnforcementHours` | Not set: 72 hours, once the device is idle | The same | 24 hours | 24 hours |

Every tier also has these settings, and a version without one of them is **Custom**:

- the `Read` rules of the recommended settings for files with credentials. A tier adds the missing ones, but not the
  exception for `.env.example`: add `Read(!**/.env.example)` at the end of **Never allow** yourself if you need it
- no mode that skips all permission questions, in Claude Code and in Claude Desktop
- `parentSettingsBehavior` set to `merge`
- a question before Claude Desktop starts a subagent: `Task` set to `ask` in `builtinToolPolicy`
- **Claude Desktop's own tools run without asking**

The page doesn't notice an exception of your own, such as `Read(!**/.env)`, that undoes one of these `Read` rules.

**Groups with settings of their own** on [Who gets what](#who-gets-what) keep those when you choose another tier here.

**In the setup, a tier also decides two other settings.** Personal leaves **Org CLAUDE.md** empty, and the other three
fill it with rules for Claude. Company and Regulated set **Where these settings apply** under **Gateway lane** to **Terminal,
editors and Claude Desktop's Code tab**. Choosing a tier on this page changes
neither.

**What your organization wrote stays:** texts, announcements, models, allowed websites, and the rules that you added. A
list of MCP servers stays too. In Personal and Team, people can then
[add other servers to it in their own settings](https://code.claude.com/docs/en/managed-mcp). Only an empty list goes
there, because it blocks every server. If **Gateway lane** or **Lanes (raw)** leaves out or replaces a setting of the
tier, choosing the tier removes that. Personal and Team don't set `allowedMcpServers` and `disableAutoMode`, so one that
is left out there stays left out.

**A version without a `fleet` section** has no settings for Claude Desktop. A tier then changes only Claude Code, and
Personal and Team are the same.

What to know before you choose:

- **Every tier** runs shell commands in a sandbox on a Mac, on Linux and in WSL 2. If a tool fails there, exclude its
  command with `excludedCommands` in **20-security (raw)**. Before Claude Code 2.1.345, a repository can still exclude
  commands by itself.
- **Auto mode in Personal and Team:** from 2027-02-16, it needs
  [a model provider that returns Anthropic's safety checks](https://claude.com/docs/third-party/claude-desktop/gateway-auto-mode),
  [Claude Code 2.1.345 or later](https://code.claude.com/docs/en/permission-modes#eliminate-prompts-with-auto-mode), and
  Claude Desktop 19.9903.1 or later. Otherwise, actions wait for an approval or don't run.
- **Personal and Team on Windows** have no sandbox outside of WSL 2. PowerShell asks for every command, also in auto
  mode. Bash from Git for Windows searches a folder without asking, and can show a secret file. In WSL 2, commands run in
  the sandbox instead. If you turn off **PowerShell always asks**, auto mode runs commands without a question, and a
  folder search there can show a secret file too.
- **Company and Regulated** use **Sandbox, fewer questions**. Claude Code then asks each person once to approve the
  settings, and exits if they refuse. [Tell people about it first](#shell-commands-and-secret-files). In plan mode, every
  Bash command asks. `/goal`, people's own status lines and the hooks of most plugins
  [stop working](https://code.claude.com/docs/en/settings-reference#allowmanagedhooksonly).
- **Company and Regulated ignore the permission rules in people's own files and in projects,** also those that block
  something. Copy the ones that you rely on into **Permissions** first.
- **Company and Regulated stop the MCP servers that people already use in Claude Code,** unless they are in your **MCP
  allowlist**. Without a list, all of them stop.
- **People's own plugins off in Claude Desktop,** as in Team, Company and Regulated, doesn't remove plugins that somebody
  [already uploaded](https://claude.com/docs/third-party/claude-desktop/configuration#userpluginuploadsenabled), and
  doesn't limit Claude Code in a terminal.
- **Desktop extensions** stay unset, because `false`
  [also stops the `.mcpb` bundles of plugins](https://claude.com/docs/third-party/claude-desktop/configuration#isdesktopextensionenabled),
  your organization's own too. In Company and Regulated, `isLocalDevMcpEnabled` stops most of them anyway. Choosing a
  tier removes a value that you set.
- **Company and Regulated in Claude Desktop** also stop
  [most plugins' local servers](https://claude.com/docs/third-party/claude-desktop/configuration#islocaldevmcpenabled).
  24 hours after an update is downloaded, the app
  [restarts, also while somebody uses it](https://claude.com/docs/third-party/claude-desktop/configuration#autoupdaterenforcementhours),
  but not while Claude works on a task.
- **The locks of Company and Regulated for Claude Code** count in the terminal and in editors. They reach the Code tab of
  Claude Desktop only if you
  [let your rules reach it](devices.md#let-your-rules-reach-the-code-tab) under **Gateway lane**, as the setup does for
  these two tiers. Without that, the page and the version's page say so. They never reach
  Cowork or Chat, where only the settings on Fleet lane count. People can also sign in to claude.ai in Claude Desktop and
  leave all of these settings, unless their device may [use only this gateway](devices.md#allow-only-this-gateway).
- **Regulated** can stop tools that a command reads from the home folder, such as a Node.js or Python installed there.
  In Claude Desktop, [connector icons, hosted previews and MCP Apps widgets](https://claude.com/docs/third-party/claude-desktop/configuration#disablenonessentialservices)
  don't work.

Anthropic has [profiles for Claude Desktop](https://claude.com/docs/third-party/claude-desktop/security-profiles) called
Standard, Restricted and Locked down. They are something else: examples for Claude Desktop alone, with other values.

Each tier was started on a real gateway. Auto mode, `allowManagedExcludedCommandsOnly` and
`blockReadsOutsideWorkingDirectories` weren't tried on a Mac or on Windows. Also not tried: whether a terminal session
starts in Manual mode with `permissions.defaultMode`, and whether skills in the Code tab can read their own files with
`allowManagedPermissionRulesOnly`.

### Shell commands and secret files

A `Read` rule stops Claude's own file tools, and shell commands that name the file, such as `cat .env`. It doesn't stop
[a command that reads the file without naming it](https://code.claude.com/docs/en/permissions#read-and-edit). In tests
with Claude Code 2.1.358 and made-up files, these printed a `.env` in Manual mode **without a question**:

- `grep -r word .` in Bash, on a Mac and on Linux
- `Get-ChildItem -Recurse -Force -File | Select-String word` in PowerShell on Windows, in a terminal and in Claude
  Desktop's Code tab

A script asks first, and can read the file once somebody approves it. The Code tab on a Mac is the exception: Claude
Desktop runs commands there in a sandbox of its own, which blocked both. It can have none if its allowed websites
contain `*`.

This section makes the gap smaller. On a Mac and on Linux, the sandbox blocked these commands, unless somebody excludes
them from it, as described below. Choose a template, or set the switches one by one. If they match no template, the page
shows **Custom**.

| Template | Sandbox | Sandboxed commands run without asking | Retries outside the sandbox always ask | PowerShell always asks | Bash always asks |
|---|---|---|---|---|---|
| **Rules only** | | | | | |
| **Sandbox** | Yes | | Yes | Yes | |
| **Sandbox, fewer questions**, in the recommended settings | Yes | Yes | By **Bash always asks** | Yes | Yes |
| **Ask before every command** | | | | Yes | Yes |

In auto mode, **Sandbox, fewer questions** asks for each Bash command, even `ls`, from Claude Code 2.1.345. With
**Sandbox**, in a test on Linux, commands that only read ran without a question, and `grep -r` couldn't read the `.env`.

| Switch | What it does | Its price |
|---|---|---|
| **Run shell commands in a sandbox** | On a Mac, on Linux and in WSL 2, the system itself keeps commands and scripts from files that a `Read` rule covers | Commands can't write outside of the session's folders and a temporary folder, `git init` and `git config` can fail, and new websites ask. Tools that need a saved login or their own connection, such as `kubectl`, `aws`, `docker`, `gh` or Git over SSH, [can fail](https://code.claude.com/docs/en/sandbox-troubleshooting). On Linux and in WSL 2, commands can't read `.env.example` either |
| **Sandboxed commands run without asking** | Fewer questions where the sandbox runs. Needs the sandbox | Claude can change files in the folder, and read any file that no `Read` rule covers, without asking. In plan mode and auto mode, [it approves nothing](https://code.claude.com/docs/en/permissions#how-permissions-interact-with-sandboxing). In auto mode, that needs Claude Code 2.1.345 or later. From version 2.1.353, Claude Code [asks each person in a terminal to approve this setting](https://code.claude.com/docs/en/server-managed-settings#security-approval-dialogs), and exits if they refuse. When this is off, a save stores that while the sandbox or **Bash always asks** is on, because otherwise a repository can turn it on, also together with a sandbox of its own. Without the sandbox, a save turns this off when **Bash always asks** is on |
| **Retries outside the sandbox always ask** | When the sandbox blocks a command, Claude can [try it again outside](https://code.claude.com/docs/en/sandbox-setup#the-unsandboxed-retry-escape-hatch). Without this switch, an allow rule or auto mode can approve that without a question. It doesn't cover commands that somebody excluded from the sandbox. **Bash always asks** covers both | A question for each retry, and `claude -p` can't run them |
| **PowerShell always asks** | On Windows, no PowerShell command runs without an approval | A question for every command, and `claude -p` can't use PowerShell. Whoever approves a command that reads the file shows it to Claude |
| **Bash always asks** | The same for Bash, which is also on Windows when Git for Windows is installed | A question for every command on every system, and `claude -p` can't use Bash. Where sandboxed commands run without asking, it counts only outside the sandbox, in plan mode and in auto mode |
| **Only admins exclude commands from the sandbox** | Claude Code ignores the commands that a repository excludes from the sandbox. Only `excludedCommands` in **20-security (raw)** counts. In the recommended settings, and no template changes it | A tool that fails in the sandbox has to be excluded here, not by each person. Needs [Claude Code 2.1.345](https://code.claude.com/docs/en/changelog) |
| **Claude can't read outside of the session's folder** | [Claude's file tools can't read files there](https://code.claude.com/docs/en/settings-reference#permissions-blockreadsoutsideworkingdirectories), and commands in the sandbox can't read the rest of the home folder, other people's home folders or other drives. People can still add a folder with `/add-dir`. Other shell commands aren't blocked, but those that Claude Code recognizes as reading a file there usually ask. Needs Claude Code 2.1.257. Not in the recommended settings, and no template changes it | Tools that a command reads from the home folder, such as a Node.js or Python installed there, can stop working |
| **Block PowerShell commands that get around a Read rule** | Refuses `Select-String`, `Get-Content`, `Format-Hex`, `git grep` and `git diff --no-index` for every file. Claude's own search tool still works, and keeps to the rule | The list can never be complete |
| **Claude Desktop's own tools run without asking** | Allows `mcp__ccd_turn__update_plan` and `mcp__ccd_turn__wrap_up`, which ask in the Code tab while `allowManagedPermissionRulesOnly` is on | None known |

What to know for each system:

- **Windows** has no sandbox for Claude Code outside of WSL 2, so there a person's approval is the protection. With Git
  for Windows, Bash runs without a sandbox too: choose **Sandbox, fewer questions**, or turn on **Bash always asks**. For
  work with secret files, WSL 2 is the stronger choice. While the sandbox is on, Claude Code there says "Sandbox
  disabled" at each start.
- **Linux and WSL 2** need the packages `bubblewrap` and `socat`. Without them, Claude Code says "Sandbox disabled" when it
  starts and runs every command without the sandbox. On Ubuntu,
  [AppArmor can stop it too](https://code.claude.com/docs/en/sandbox-troubleshooting). In a container that may not create
  namespaces, every Bash command fails.
- **On Linux and in WSL 2, the sandbox covers fewer files.** A path that starts with `//**/` covers nothing in it, so
  `Read(**/.env)` protects the folder that the session starts in, with its subfolders. The recommended settings
  protect the home folders too, with `Read(//home/**/.env)` and `Read(//root/**/.env)`. A template doesn't add rules,
  so add these two to an existing version under **Permissions**, in **Never allow**. Add one for each other top folder
  with such files, as in `Read(//srv/**/.env)`.
- **A file without a rule stays readable.** One example is a `.env.local` outside of the session's folder, which the
  recommended rules don't cover. With **Sandboxed commands run without asking**, a script then reads it without a question.
  **Claude can't read outside of the session's folder** stopped that in a test on Linux.
- **Your own `Read` rules count in the sandbox too.** The recommended ones cover the saved logins of Git, `gh`, `docker`
  and `kubectl`, and `.pem` files in the session's folder, also the certificates that a tool there may need. If a tool
  fails, name its command under
  [`excludedCommands`](https://code.claude.com/docs/en/sandbox-setup#run-commands-outside-the-sandbox-with-excludedcommands)
  in **20-security (raw)**. Such a command then runs without the sandbox. Removing the rule is enough only for some
  tools, because [the sandbox hides the logins](https://code.claude.com/docs/en/sandbox-reference#credentials-hidden-by-default)
  of SSH, AWS, Azure and Google Cloud also without a rule.
- **People and repositories can exclude commands from the sandbox,** unless **Only admins exclude commands from the
  sandbox** is on. With `"excludedCommands": ["grep *"]` in a repository's `.claude/settings.json`, `grep -r` printed a
  `.env` without a question under the template **Sandbox**, in Manual mode and in auto mode. With the switch on, it no
  longer did. Claude Code before 2.1.345 doesn't know the switch. With **Sandbox, fewer questions**, the command asked.
  `"allowUnsandboxedCommands": false` in `sandbox`, under **20-security (raw)**, also stopped it: Claude Code then
  [ignores a repository's list](https://code.claude.com/docs/en/sandbox-admin-config#repository-settings-under-an-admin-required-sandbox),
  and Claude can't leave the sandbox by itself. On Windows outside of WSL 2, most PowerShell commands then don't run.
- **The Code tab of Claude Desktop** gets these switches only if you choose it under **Gateway lane**. Without that,
  the Code tab on Windows has neither a sandbox nor these questions.

No setting replaces this: keep secret files out of the folders that people open with Claude, or
[where their account can't read them](https://claude.com/docs/third-party/claude-desktop/code-sandbox). A hook that hides
the values of `.env` files is possible, but it needs a script on every device, and parts of a value still get through.

The recommended settings use **Sandbox, fewer questions**, because in a terminal or an editor, a shell command outside
of the sandbox then always asks: on Windows, also with Git for Windows, and when a command is excluded from it.
The version page gives two warnings about it, one for computers where the sandbox doesn't run, and one for what
sandboxed commands can do without a question. An existing version changes only when you save this section.

Both sandbox templates were tried on a Mac and on Windows, with `claude -p` and in the Code tab, and in a Linux
container. The PowerShell blocks were tried with `claude -p` on Windows. Auto mode and the switches **Only admins exclude
commands from the sandbox** and **Claude can't read outside of the session's folder** were tried only in a Linux
container, with `claude -p` 2.1.358. In auto mode under **Rules only**, `grep -r` printed the `.env` without a
question, because auto mode takes it as a command that only reads. Not tried: WSL 2, Windows with Git for Windows, and
commands that change something in auto mode.

**Tell people about the approval before you publish Sandbox, fewer questions.** When they next start Claude Code 2.1.353
or later in a terminal, it says "Managed settings require approval", names `sandbox.autoAllowBashIfSandboxed`, and warns
that such settings can run code. A session that is already open
[asks within about an hour](https://code.claude.com/docs/en/claude-apps-gateway-config#managed). **No, exit Claude Code**
is selected first, so whoever only presses Enter leaves Claude Code. They choose **Yes, I trust these settings**.
`claude -p` and the Code tab can't show the question, and
[usually apply the settings without it](https://code.claude.com/docs/en/server-managed-settings#security-approval-dialogs).

Claude Code 2.1.358 asked this at the start on a Mac and on Windows, and a second start didn't ask again. An open session
wasn't tried. The question [comes back](https://code.claude.com/docs/en/server-managed-settings#approval-memory) when the
settings that need an approval change, or the gateway or its certificate does. The other templates don't cause it, but
other settings can, such as hooks or an address for telemetry.

## Who gets what

This page gives a group its own settings and MCP servers. It is a list of rows. **The first row that fits a person
counts,** from the top, and nothing adds up: somebody in two groups gets only the upper row, its tier and its servers.
Everybody without a row gets the last line, the settings on Managed policy and Fleet lane. The version needs a `policy`
section. If it has none, select **Start with recommended settings** on Managed policy and publish that draft.

- **Group** is the name or the ID that your sign-in provider sends, exact, with upper and lower case. The page cuts only
  the spaces around it. Use the ID if your provider has one, because a renamed group stops matching, and no message says
  so. Write the readable name into **Name or note**. If the gateway limits sign-in to certain groups, it must be one of
  them.
- **Some providers leave the groups out** when the gateway refreshes a sign-in. With `oidc.allowed_groups`, the session
  then ends. Without it, no row fits any more, and the person gets the settings for everybody. If the provider's
  userinfo endpoint has the groups, set [`userinfo_fallback`](console.md#where-the-groups-come-from).
- **One person** can't have a row. Make a group with one member at your provider, and give that group a row.
- **Tier** gives the group [a set of settings](#tiers). **Same as everybody** gives it only MCP servers. The page
  compares the values, so a row whose settings fit no tier is **Custom**. To change such a row's servers, note or place
  doesn't change its settings.
- **MCP servers** are names from [MCP catalog](#mcp-catalog), for Claude Desktop. The **Servers for everybody** are in
  each row too. They need settings on Fleet lane.
- A new row goes to the end. **Move up** and **Move down** change the order, and each makes a draft. So for many rows,
  sort them under **Rows as JSON**.

Each change is a draft, and nothing reaches a device before you publish it. Moving or removing a row can loosen
somebody's settings or make them stricter. So before you publish, enter the groups of a person under **Check one
person**. It names the row that counts, and what the other rows that fit would give this person instead. If the
sign-in is limited to groups and none of them fits, it says that the person can't sign in.

**The page and the version's page warn when a row is less strict than one below it.** Somebody in both groups then gets
the less strict one. The warning compares only these locks, as the groups get them from the gateway:

- the settings of the table in [Tiers](#tiers) in which the tiers differ. For `allowedMcpServers`, only whether there is
  a list
- the settings that turn off bypass permissions mode, in Claude Code and in Claude Desktop, and `Task` set to `ask`
- `enabled`, `allowManagedExcludedCommandsOnly` and `allowUnsandboxedCommands: false` in `sandbox`
- the rules under `ask` that the switches of [Shell commands and secret files](#shell-commands-and-secret-files) write,
  but not **Sandboxed commands run without asking**
- the rules under `deny`, without the exceptions that start with `!`

**Check one person** names every setting that differs between two rows.

**The version's page also warns when a Custom row lacks one of these locks that the settings for everybody have,** and
names the settings. A row with a tier gets no such warning, because the tier's name says what it does.

**What a tier in a row doesn't set:** the settings that every tier has. The `Read` rules for files with credentials, the
lock on bypass permissions mode and the question before a subagent come from Managed policy and Fleet lane, also for a
row with Regulated. So choose a tier for everybody on Managed policy first. Your own **MCP allowlist** stays too if it
has entries. In a row with Personal or Team, people can add other servers to it in their own settings.

**Company and Regulated need two more things.** Their locks reach the Code tab of Claude Desktop only if you
[let your rules reach it](devices.md#let-your-rules-reach-the-code-tab) under **Gateway lane**. That is one choice for
all groups. And unless the group's devices may [use only this gateway](devices.md#allow-only-this-gateway), people can
sign in to claude.ai in Claude Desktop and leave these settings.

### A row that is less strict

Some settings can't be undone for a group once the policy for everyone has them: `disableAutoMode`, `allowedMcpServers`,
`autoModeEnabled`, `isDesktopExtensionEnabled`, `autoUpdaterEnforcementHours`, and the rules under `ask` that the
switches of [Shell commands and secret files](#shell-commands-and-secret-files) write. If a row is less strict in one of
them, the console moves them out of that policy, into a policy that names everybody who can sign in. So
`oidc.allowed_groups` must be set then, with every name written out. Otherwise the console refuses the save and names
the settings. A list of email domains alone isn't enough. For `allowedMcpServers`, this is so only if everybody has an
empty list, because a list with entries stays in every row that doesn't name servers of its own.

**Then only the groups of `oidc.allowed_groups` reach a model.** The gateway checks that list at the sign-in and when it
refreshes one, at most `session.ttl_hours` later. If you take a group out of the list, somebody who is in none of the
others would keep working until then, without the settings that such a row moved out. So the console also writes the
list as `groups` into each upstream of `gateway.yaml`, and the gateway answers that person's next request with an error
(400): "you aren't in a group that can use this gateway". This needs Claude Code 2.1.314 or later as the gateway.

- **An upstream with a `groups` list of its own** keeps it. Every group in it must be in `oidc.allowed_groups` too, or
  the console refuses the save.
- **Your own prices no longer reach Claude Code.** The gateway
  [doesn't send the prices of `pricing.overrides`](https://code.claude.com/docs/en/claude-apps-gateway-config#send-the-rates-to-signed-in-clients)
  for a model whose first upstream has a `groups` list. `/usage` then shows Claude Code's own prices, times your
  `multiplier`. Effective spend and the spend limits still use yours. The version's page warns about this.
- **The `gateway.yaml` on a version's page, and the one in an export, have these lists.** If you copy it, change it and
  import it, the console takes out the ones that it wrote itself, and the message after the import names the upstreams.
  Any other list stays as your own, and doesn't follow `oidc.allowed_groups`. That is also so for a list from an older
  version or another install. Delete it if you didn't write it, unless you import the `managed` block with it: then the
  lists keep out people whose group you took away. The version's page warns when a list has
  a group that can't sign in, and when every upstream has a list and a group that can sign in is in none of them.

### Rows as JSON

Here you can write settings that no tier has. `claude` takes the keys of Managed policy, except the organization's
`CLAUDE.md` and `apiKeyHelper`. `desktop` takes the keys of Fleet lane with the badge **Both lanes**, and
`isLocalDevMcpEnabled`. A row with `settings` may have no servers:

```json
[{"group": "lab", "servers": [], "settings": {
  "claude": {"disableAutoMode": null, "sandbox": {"autoAllowBashIfSandboxed": false}},
  "desktop": {"autoModeEnabled": null}}}]
```

- **A key that you leave out** has the same value as for everybody, also inside `sandbox`.
- **`null`** means that the setting isn't set for this group. Only `disableAutoMode`, `allowedMcpServers`,
  `autoModeEnabled`, `isDesktopExtensionEnabled` and `autoUpdaterEnforcementHours` can have it.
- **`permissions.ask`** replaces only the rules that the switches of
  [Shell commands and secret files](#shell-commands-and-secret-files) write. Other rules that everybody has stay,
  because the gateway adds such rules up.
- **`permissions.allow`** replaces the list that everybody has.
- **`permissions.deny`, `deniedMcpServers` and `blockedMarketplaces`** add to what everybody has. But a rule with `!`
  under `permissions.deny` can undo one that everybody has, and no warning says so.
- **`builtinToolPolicy`:** a tool that asks for everybody keeps asking, also if the row has `Task` set to `allow`.
- **`allowedMcpServers`** as `null` or `[]` keeps the list that everybody has, if it has entries. Otherwise, `null` means
  no list, and `[]` an empty one.
- **A version without a `fleet` section** gives a row with `settings` only the ones for Claude Code. Its servers and its
  `desktop` settings then reach nobody, and the version gets a warning.
- **A key that a row doesn't have,** such as a mistyped `settings`, does nothing. The version gets a warning, which
  doesn't repeat the key.

If this field is refused, the message counts the rows from 0: `mcp.grants[0]` is row 1.

## MCP catalog

This page holds the MCP servers that Claude Desktop can offer through the gateway. [Who gets what](#who-gets-what) says
who gets them. The version needs a `policy` section. First save the catalog. Then open **Who gets what** from the draft
that this made, so that it knows the new servers.

- An entry may not hold a credential, a header or a command, because every device that gets it would receive them.
  Use `oauth`.
- A server that no row names, and that isn't for everybody, reaches nobody. The page lists such servers.

## Fleet lane

If a version with a `policy` section has no `fleet` section, the gateway refuses Claude Desktop, except for groups that
have servers and no settings of their own on [Who gets what](#who-gets-what). Select **Start with recommended
settings**, and publish the draft. The gateway gets the settings of this page only from a version with a `policy`
section. Without one, the page leads to Managed policy, where the button of the same name adds it, and a `fleet` section
if there is none. If you wrote the `managed` block yourself, add `desktop: {}` to its policy with `match: {}` instead,
because that button replaces the block. The import form is for the two files of the Office service.

**The recommended settings aren't those of a [tier](#tiers).** If you use a tier, choose it again for the
new draft before you publish it. The page that opens after the button links to Managed policy for that draft. The link in
the menu opens the active version. Otherwise, people get Claude Desktop without the
tier's settings for it.

A policy key with the badge **Both lanes** reaches Claude Desktop through the gateway and through the Office service.
The rest of the page is for the Office service only:

- **Desktop through the Office service only.** The gateway refuses these policy keys, for the reason shown there.
- **MCP catalog and grants.** This is another catalog than the one on the MCP catalog page. A user gets the
  servers of all their groups together.
- **Inference.** The add-in uses `addin_gateway_url`, or `gateway_url` when that is empty. For the add-in,
  both apply only to tokens for `gateway_audience`.
- **Models.** This list is for a Desktop on the Office service. A Desktop on the gateway uses Model catalog.

No key is required. A key that isn't set uses Claude Desktop's own default. Read these before you set them:

- **`deploymentOrganizationUuid`** is the deployment ID. **Never change it, also when the gateway's address changes.**
  Claude Desktop keeps people's sessions, skills and plugins under this ID and [doesn't move them to a new
  one](https://claude.com/docs/third-party/claude-desktop/configuration#deploymentorganizationuuid). The setup and
  **Start with recommended settings** make one from the gateway's address when they let Claude Desktop in for the first
  time. If people already use Claude Desktop with this gateway, **Start with recommended settings** keeps the ID that you
  have, and adds none if you have none.

  To add one yourself, make the ID with `uuidgen`, or with `[guid]::NewGuid()` in PowerShell. Then:

  1. Update Claude Desktop to 5.11492.0 or later on every device. Older versions copy less or nothing, and
     [a later update brings back little of it](https://claude.com/docs/third-party/claude-desktop/admin-console-migration#devices-that-migrated-on-an-earlier-release).
  2. Decide what may come along. Claude Desktop copies without asking. The copy includes people's memory, saved skills,
     uploaded plugins, folders that Claude can then read and change, and scheduled tasks, which run if they were on.
     To keep tasks out of Auto mode, set `autoModeEnabled` to `false`. To leave the plugins out, set
     `userPluginUploadsEnabled` to `false`. Both settings also limit what people do later, and the plugins don't follow
     when you allow uploads again.
  3. Save the ID here, in double quotes.
  4. On the draft that follows, set `claudeAiImport` to `{"automatic3pImport": true}`. Without it, nothing comes along by
     itself.
  5. Publish only this last draft. It has all the changes.

  If you wrote the `managed` block yourself, put these keys into its `desktop` part instead.

  Claude Desktop then
  [copies the earlier sessions](https://claude.com/docs/third-party/claude-desktop/import#automatic-import-of-earlier-third-party-sessions)
  to the new ID, shortly after it starts. Each computer copies only once, so don't try it with another ID first. What
  people make after an ID is set isn't copied, so this doesn't help you change an ID. No version brings
  [everything](https://claude.com/docs/third-party/claude-desktop/admin-console-migration#what-is-not-migrated).
- **`claudeAiImport`** lets people
  [bring earlier chats and projects into Claude Desktop](https://claude.com/docs/third-party/claude-desktop/configuration#claudeaiimport).
  `enabled` turns the import on. `exportEnabled` adds the export, and does nothing without `enabled`. `bannerBehavior`
  is `off`, `detect` or `show`. Set `off` to keep the import prompt away. `automatic3pImport` is for a deployment ID that
  you add later, and works without `enabled`.

  `allowedOrganizationUuids` limits `enabled` to people who sign in to one of these claude.ai organizations. It also turns
  off the import from a file and from earlier sessions on the computer. **Claude Desktop before 2.26454.0
  [ignores the list](https://claude.com/docs/third-party/claude-desktop/configuration-changelog)** and allows every
  import. An empty list allows none. To set no limit, leave the field out: this page refuses `null`, because the gateway
  drops it without a word.
- **`builtinToolPolicy`**: `ask` prompts in every permission mode, Auto mode included. In a Cowork
  task, `ask` on a tool that works with files may block the tool instead, so test this on your version. This
  isn't a security boundary, because Claude can often do the same thing through the shell. To be asked about
  shell commands too, set `Bash` to `ask`, and on Windows also `PowerShell`. Prefer plain tool names like these:
  a rule with an argument, such as `Bash(curl *)`, may not prompt in a Cowork task, on an older version, or on a
  device that has its own managed settings for Claude Code. See
  [Anthropic's reference](https://claude.com/docs/third-party/claude-desktop/configuration#builtintoolpolicy).
- **`codeDefaultPermissionMode`** is the mode that new sessions in the Code tab start in: `manual`, `acceptEdits`,
  `plan`, `auto` or `dontAsk`. Without it, they
  [normally start in Auto mode](https://claude.com/docs/third-party/claude-desktop/configuration#automodeenabled). With
  `autoModeEnabled` set to `false`, they started in "Accept edits" in our tests. Claude changes files without asking in
  both. The recommended settings use `manual`. An existing version doesn't get it by itself: save `"manual"` here and
  publish. It works after Claude Desktop restarts.

  This isn't a lock. People can pick another mode, which Claude Desktop
  [remembers for each folder](https://code.claude.com/docs/en/desktop#choose-a-permission-mode), except Plan. **Always
  allow** on a question about a file can switch that session to "Accept edits".

  Anthropic says that `permissions.defaultMode` can set the start mode too. On Managed policy, it didn't change the Code
  tab in our tests, even when those settings went there. Anthropic's reference doesn't list `codeDefaultPermissionMode`,
  so test it on your version, and again after an update of Claude Desktop. It worked with 20.12914 on Windows, both
  with Auto mode available and with it turned off. On a Mac, we tested it only with Auto mode turned off.
- **`disabledBuiltinTools`**: a rule with a relative path, such as `Read(**/.env)`, covers only the project
  folder in the Code tab. For Cowork tasks too, start the path with `//`, as in `Read(//**/.env)`, and test this
  on your version.
- **`coworkTabEnabled`, `chatTabEnabled` and `chatAdvancedFileAnalysisEnabled`**: Desktop versions after 4.4212
  ignore these since 17 December 2026, so `false` no longer hides chats or tasks. Use `desktopHome`, where `off`
  leaves only Code.
- **`sessionRetentionHold`**: Desktop versions after 4.4212 ignore this since the same date, and the retention
  periods then delete the idle sessions that it kept. To keep them, set all three `...SessionRetentionDays`
  keys to 3650, wait until every device has the new periods, and then remove the hold.
- **`chatSessionRetentionDays`** doesn't cover new conversations that are tasks. Set
  `coworkSessionRetentionDays` too, or Desktop never deletes them.
- **`mcpToolTimeoutSec`** below 600 also shortens the time limit of shell commands in the Claude tab.
- **`disableBypassPermissionsMode`** needs gateway 2.1.281 or later.

## Served config

This page changes nothing. It shows the active version beside what the gateway serves **you**, and names the
page that sets each key in the active version. It doesn't compare the values. If the gateway answers
`/user/bootstrap` with 404, the policy that matches you has no `desktop` block, so Claude Desktop can't use the
gateway. That is normal for a version without a `fleet` section. [Fleet lane](#fleet-lane) says how to let it in.

## Refusals and warnings

The console refuses a save that is unsafe or can't work, and says why. Nothing is stored.

A warning is different. The version is saved and you can publish it, but a setting is less strict than the
recommended one, or worth a second look. The version's page lists its warnings, and **Publish** and **Roll
back to this** show how many there are.

A `managed` block that you wrote yourself can hold policies for groups (`match.groups`) or an email domain
(`match.email_domain`) before the one with `match: {}`. The check reads each of them together with the policy for
everyone, [as the gateway combines them](https://code.claude.com/docs/en/claude-apps-gateway-config#managed), and a
message names the policy by its place in the list, from 0. A value that a group only inherits, or repeats, is named
once, for the policy for everyone. If policies before that one name everybody who can sign in, somebody gets it alone
only after you take their group or domain out of the sign-in list, until the gateway refreshes their sign-in. The
warnings then name the first of those policies, and the refusals still cover the last one. A value of its own is named
for the group too. All policies must use the same one of `code`, `cli` and `settings`. With `policy_mode: layered`, a
person gets every policy that matches. That gets a warning, because the check doesn't combine more than two.

A group's `sandbox` block replaces the whole block of the policy for everyone. So write it whole. A block without
`enabled: true` turns the sandbox off for that group, and gets a warning when it is on for everyone.

One warning names the Claude Code settings that can run programs on people's computers, such as `hooks`,
`statusLine`, `otelHeadersHelper` and the variable `CLAUDE_CODE_SHELL_PREFIX`. Claude Code asks each person first in
an interactive session. Sessions that can't ask, such as `claude -p`, the VS Code chat panel and Claude Desktop's Code
tab,
[usually apply them without asking](https://code.claude.com/docs/en/server-managed-settings#security-approval-dialogs).
Publish such a version only if you trust each of those programs.

Another warning says that `enabledPlugins` turns on a plugin for everyone who gets the policy. A plugin can bring
hooks and MCP servers, and `allowManagedHooksOnly` [doesn't stop the hooks of such a plugin](https://code.claude.com/docs/en/settings-reference#allowmanagedhooksonly).
The console can't see what a plugin holds. Have the marketplace
[pin each plugin to a commit](https://code.claude.com/docs/en/plugin-marketplaces) with `sha`, because the address of a
marketplace takes only a branch or a tag.

A page can say that a section is damaged. The version's stored text then has a shape that no page writes, for example
after somebody changed the database by hand. Select **Roll back to this** beside an earlier version on **Gateway config**.
A damaged section of Fleet lane can also be imported again.

The gateway still has the last word. A setting that the console doesn't know can fail when a replica tries
the version.

## Before you save

- **Your sign-in can end while you type.** A page with a large text box checks this before it sends the form. If the
  sign-in has ended or the console answers with an error, your text stays on the page, and you can send it again later.
- **Check which version you edit.** The page shows it under the title. A page opens on the active version, or
  on the newest draft when nothing is published. After a save it stays on the new draft.
- **Know whether the gateway restarts.** A change to what `gateway.yaml` holds restarts each replica once. A
  change to `site`, `fleet.mcp`, `fleet.inference` or a key under **Desktop through the Office service only** doesn't.

# Sign in and manage spend

The console has no login of its own. You sign in through the gateway. For the pages under **Configuration**, see
[Which configuration page to use](configuration-pages.md).

## Who can sign in

You need to be in a group that `admin.admin_groups` in `gateway.yaml` names. The gateway checks it for the
spend pages, and the console checks the same list in the active version for all its pages. A new list counts
as soon as its version is active.

Write each group exactly as your identity provider puts it in the token, in the same case. That is a name for
most providers. For Microsoft Entra ID, it is an object ID, or the value of an App Role. Write the group itself, because the console ignores
an entry with a `${NAME}` reference. So you can't publish a version with such an entry. If one is active without
another group, nobody can use the console.

**The console's check is the only one on the configuration pages**, because they work on the console's own
database. Anybody in one of these groups can change what every device gets.

A console with a new database leads every page to its setup, which starts with a setup code. Its log or
`SETUP_TOKEN` has the code. The setup ends when the gateway accepts the person who signs in as an admin, and
its pages are gone after that. If nobody can sign in as an admin any more, [open the setup
again](setup.md#get-back-in). If no version is active later, the console has no list and sends everybody to
**Not authorized**. A console that runs without a database lets everybody who signs in open its pages. The
gateway then decides what they see, and there are no configuration pages to change anything.

Many providers list only direct membership in the token. Microsoft Entra ID lists nested groups too, so members of a
group inside an admin group are admins as well. With the others, if a member of a nested group lands on **Not
authorized**, add that person to the group directly, or have the provider send nested groups too.

## Where the groups come from

The gateway reads your groups from the identity provider when you sign in. It writes them under `groups` in
its own token, whichever claim the provider used. The console reads only the gateway's token.

So you say where the provider keeps the groups in one place, the `oidc` section of `gateway.yaml`. The
settings are `groups_claim`, `groups_jsonpath`, `google_groups` and `userinfo_fallback`. The console has no
setting to match.

If the provider sends no groups, the gateway's token has none, and nobody is an admin. The console then shows
**Not authorized** to everyone.

## Set up your identity provider

On a new install, the setup asks for the provider and writes the `oidc` section of `gateway.yaml` for you.
[Set up a new install](setup.md#4-sign-in) describes that step. You need no file for it.
[Set up Microsoft Entra ID, Keycloak or Pocket ID](providers.md) lists what to select at these three providers.

To change the provider later:

1. Register a confidential OpenID Connect web application with the new provider. Give it one redirect address,
   the gateway's address followed by `/oauth/callback`.
2. Copy the YAML of the active version from **Gateway config**, without its `managed:` block.
3. In its `oidc` section, change the `issuer` and the `client_id`. [Add a key](configuration-pages.md#add-a-key)
   describes what to write for the new `client_secret`, and where to paste it.
4. Go on with the groups, the publish and the test, as [Change the sign-in](publish-runbook.md#change-the-sign-in)
   describes.

The table lists what else `oidc` needs for each provider. The setup sets the same for you, except for Dex,
App Roles and lightweight access tokens. For these, choose **Another provider** there. "The default" means that you leave
`scopes` out. The gateway then asks for `openid`, `profile`, `email` and `offline_access`.

| Provider | `scopes` | Groups | Also needed | Checked |
|---|---|---|---|---|
| Microsoft Entra ID | The default | Add a groups claim to the app registration. It holds object IDs. For names, define App Roles and set `groups_claim: roles` | `issuer` is `https://login.microsoftonline.com/<tenant-id>/v2.0`. The client secret expires. See [Microsoft Entra ID](providers.md#microsoft-entra-id) | Tested, with a groups claim and with App Roles |
| Okta, org authorization server | `[openid, profile, email, offline_access, groups]` | Allow your groups in the app's groups claim filter. See Okta's [Customize tokens with a groups claim](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/) | `userinfo_fallback: true` and `scope_on_refresh: true`. Okta returns an ID token on a refresh only if asked again | Documentation |
| Okta, custom authorization server | The default | Have the server return `email` and `groups` in the ID token. The same page of Okta describes it | `scope_on_refresh: true`, for the same reason | Documentation |
| Google Workspace | `[openid, profile, email]` | Set `google_groups`, with `service_account_json_path` and `admin_email`. A group is then its email address. The service account needs [domain-wide delegation](https://knowledge.workspace.google.com/admin/apps/control-api-access-with-domain-wide-delegation) | `issuer` is `https://accounts.google.com`. Set `extra_auth_params: { access_type: offline, prompt: consent }`, because Google ignores `offline_access` | Documentation |
| Keycloak | The default | Use roles. Turn on **Add to ID token** in the mapper for realm roles or for client roles. Set `groups_claim` to `/realm_access/roles` or to `/resource_access/<client-id>/roles` | `issuer` is the Keycloak address followed by `/realms/<realm>`. Set `userinfo_fallback: true` if the client uses lightweight access tokens, and turn on **Allow UserInfo with lightweight access token** for the client in Keycloak. That case is untested. See [Keycloak](providers.md#keycloak) | Tested, with realm roles |
| Dex | `[openid, profile, email, offline_access, groups]` | Nothing in `oidc`. Dex lists the groups under `groups` | Nothing | Tested |
| Pocket ID | `[openid, profile, email, offline_access, groups]` | Nothing in `oidc`. Pocket ID lists the group names under `groups` | `issuer` is Pocket ID's `APP_URL`. A person can untick `groups` during sign-in, and is then no admin. See [Pocket ID](providers.md#pocket-id) | Tested |

**Tested** means that a sign-in through the console passed with this provider.
[The provider guide](providers.md) gives the date, the versions and what wasn't tried for Microsoft Entra ID, Keycloak
and Pocket ID. Dex is the provider of the [local stack](../dev/README.md), and `dev/check_signin.py` signs
in with it. **Documentation** means that the row repeats what these pages say, and isn't tested with this console:

- Anthropic's [Identity provider setup](https://code.claude.com/docs/en/claude-apps-gateway-deploy#identity-provider-setup)
  and its [list of `oidc` settings](https://code.claude.com/docs/en/claude-apps-gateway-config#oidc), for
  every row.
- Keycloak's [Role mappings in the token](https://www.keycloak.org/docs/latest/server_admin/#_oidc_token_role_mappings)
  and its [OpenID Connect endpoints](https://www.keycloak.org/securing-apps/oidc-layers).
- Dex's [Custom scopes, claims and clients](https://dexidp.io/docs/configuration/custom-scopes-claims-clients/).
- Pocket ID's [Scopes and claims](https://pocket-id.org/docs/guides/scopes-and-claims) and
  [OIDC endpoints](https://pocket-id.org/docs/reference/oidc).

The gateway refuses a person whose email the provider marks as not verified, and no setting changes that. A new person
in Keycloak or Pocket ID starts that way. Without an email in the token, the gateway accepts the person, unless
`allowed_email_domains` is set. The console then shows the person's ID in place of the address.

Never write a group or a role that everybody has under `admin.admin_groups`. [Keycloak](providers.md#keycloak) has
three such roles.

Any other provider works if it serves `/.well-known/openid-configuration`, supports the authorization-code
flow, and returns `email` and your groups in the ID token. If it returns them only from its userinfo
endpoint, set `userinfo_fallback: true`. Anthropic's page has the details.

## Sign in

1. Open the console and select **Sign in through the gateway**.
2. Select **Open verification page**, and check that both pages show the same code.
3. Sign in with your identity provider. The console page continues by itself.

Some browsers open the verification page in place of the console page. Then open the console's address again after
step 3, and it goes on with the same code. If the gateway doesn't take a code any more, select **Get a new code**.

A session lasts as long as the gateway's token, which `session.ttl_hours` in `gateway.yaml` sets. If your
identity provider removes someone from an admin group, an open session keeps its access until then. Keep the
console on a private network.

## Forms from another site

The console refuses a form that comes from another site, also from another host of your own domain. Otherwise, such a
page could publish a config with your session. The browser says where a form comes from. If you get the page **The
console refused this form** for a form of your own, look for the reason here:

- An old browser, or one that opened the console over plain HTTP, says only the address of the page. The console then
  compares that with the address in the request and with `PUBLIC_URL`. If a proxy changes the `Host` header,
  `PUBLIC_URL` must be the address that you open.
- **Keys** and the setup always need the right `PUBLIC_URL`, or `localhost` on the computer that runs the console.

A program that sends no `Origin` and no `Sec-Fetch-Site` header isn't refused for this reason, except
on **Keys** and in the setup.

## The pages

| Page | What it shows |
|---|---|
| **Effective spend** | For the first 100 users with recorded spend, the cap that applies and the spend so far. The highlighted group is the one whose cap applies |
| **Spend limits** | The first 200 caps. You can add and delete caps here |
| **Audit log** | The last 100 changes to caps, with the ID of the person or the API key that made each one. Reading a page isn't recorded |
| **Groups** | The groups that appear in a cap or in a user's token, with their members and spend. It reads the first 200 caps and 100 users, so a group that is missing may still exist |
| **Served models** | The models that the gateway serves now. You can [send a test message](#test-a-model) to one or to all of them |

If the gateway can't be reached, or refuses a request, the page says so at the top. A `$0.00` under such a
message means that nothing was read.

## Test a model

The gateway doesn't call a model provider when it starts, so a wrong key shows only with the first message. On
**Served models**, choose a model and select **Send a test message**. The console sends one short message through
the gateway with your own token, and shows the first 80 characters of the answer. If the model gives no text, for
example because it used the few tokens to think, the page says so. That is an answer too.

**Test every model** sends the same message to each model in the list, four at a time. The table then shows which
models answered and why the others failed. A model that gives no answer within 20 seconds counts as failed, so test
that one alone. After 45 seconds the test stops, and a model without a result shows **Not tested**. Test every
model after the setup and after you add a provider, because Claude Code shows no error when a model fails that it uses
in the background.

The list also holds the gateway's built-in models. The test of one that your provider doesn't have fails, although your
key is right. You can then
[offer only the models that your provider has](configuration-pages.md#offer-only-the-models-that-your-provider-has).

Each test costs a few tokens and counts toward your own spend. If you have reached your cap, or the model can't
answer, the page shows the gateway's own message.

Some providers repeat a wrong key in their error. The page shows `[redacted]` in place of a key that is saved on
[Keys](configuration-pages.md#keys), a password in a link and a text with a known form of a key, such as `sk-`. It
can't recognize every other key, for example one that is only in the gateway's environment, or a saved one that the
provider shortened or changed. If the console can't read its folder for keys, the page says so and leaves the text out.

If the gateway says `all upstreams failed`, no provider could be reached or gave a usable answer. The gateway's log
has the reason.

## Caps

A cap is for one user, each member of a group, or everybody in the organization, and for a day, a week or a month.
**A cap on a group isn't shared.** Each member can spend up to it. A cap takes effect on the next request.

A group can also have one monthly budget for all its members, a
[pooled budget](https://code.claude.com/docs/en/claude-apps-gateway-config#pooled-budget-order). You set it through the
gateway's API. **Spend limits** shows it beside the group's monthly cap. It stays when you change that cap here, and
**it is deleted with the cap**.

For each period, the gateway uses the user's own cap if there is one, then the group's, then the
organization's. For a user in several groups it takes the lowest group cap, or the highest if
`admin.group_limit_mode` is `max`.

## What a blocked user sees

The gateway refuses the request, says that the spend limit is reached, and gives the reset date if the cap is
above $0. It adds the text of `admin.blocked_message`, so write one that tells people what to do:

```yaml
admin:
  blocked_message: request an increase at https://access.example.com
```

To change it, import the new `gateway.yaml` on **Gateway config** and publish it. Anthropic documents caps in
[Claude apps gateway spend limits](https://code.claude.com/docs/en/claude-apps-gateway-spend-limits).

# Set up Microsoft Entra ID, Keycloak or Pocket ID

Use this guide during [step 4 of the setup](setup.md#4-sign-in). It lists what to select at your sign-in provider,
what to copy, and what to enter in the setup. For Okta, Google Workspace, Dex and other providers, see the table in
that step.

Each section starts with what was tested. A step that wasn't tried says so.

## Which value goes where

The setup shows one value that you copy to the provider: the redirect address. Select the copy button beside it. If
you kept the gateway's address from step 3, it is `http://localhost:8091/oauth/callback`.

The provider gives you the values for the setup:

| The setup asks for | What to enter |
|---|---|
| **The provider's address (issuer)** | The address under which the provider serves `/.well-known/openid-configuration` |
| **Client ID** | The ID of the application that you add at the provider. It isn't secret |
| **Client secret** | The secret of that application. The setup stores it in a file, and no page shows it again |
| **Groups claim** | The place in the token where the provider lists a person's groups or roles. Only **Keycloak** and **Another provider** ask for it |
| **Scopes** | Only **Another provider** asks for it. Leave it blank for App Roles of Entra ID. In a repair, Pocket ID also appears as **Another provider**: keep the scopes that are there, because they have `groups` |
| **Also ask the userinfo endpoint** | Only **Another provider** asks for it. Leave it unticked, except for a Keycloak client with lightweight access tokens. Such a client also needs Keycloak's option **Allow UserInfo with lightweight access token**, which is deprecated |
| **Who may change settings**, in step 5 | The admin group, written exactly as the provider sends it |
| **Who may use Claude**, in step 5 | Optional. Leave it blank until your first sign-in works. Blank means everybody who can sign in at the provider |

On Kubernetes, you don't paste the client secret. It is `OIDC_CLIENT_SECRET` in `gateway-keys`: see
[Add the keys](kubernetes.md#4-add-the-keys).

In a repair, the page can also show the box **Leave out what this page doesn't ask for**.
[Get back in](setup.md#get-back-in) describes it.

## Find the reason for a failed sign-in

Two places show what went wrong:

- **The last page of the setup.** If you signed in but aren't an admin, it lists the groups from your sign-in beside
  the groups that may change settings.
- **The gateway's log.** If the gateway's page says "Sign-in could not be completed.", the console shows "Sign-in
  failed: access_denied". Neither says why. The log does, after `token exchange failed`.
  [Step 8 of the setup](setup.md#8-start-the-gateway-and-sign-in) has the command for Docker, and
  [Install on Kubernetes](kubernetes.md#4-add-the-keys) has the one for a cluster.

If you filled in **Who may use Claude** and none of your groups is in it, the gateway refuses the sign-in, and the
last page of the setup doesn't list your groups. The log then has `user is not a member of an allowed group`.

The tables of mistakes below name the other texts to look for.

## Microsoft Entra ID

**Tested** on 2026-12-25 with gateway 2.1.355, in a tenant without a paid Entra plan. A sign-in passed in both ways
that this section describes. Not tried: a person in more than 200 groups, nested groups, a group that is assigned
to an App Role, a secret that has expired, and the renewal of a session.

Entra can tell the gateway who is an admin in two ways.

| Way | What you enter as the admin group | Choice in the setup |
|---|---|---|
| A groups claim | The object ID of a security group | **Microsoft Entra ID** |
| App Roles | A name that you choose, such as `lockkeep-admin` | **Another provider** |

Use App Roles if you want a name, or if an admin can be in more than about 40 groups, nested ones included. The
console keeps the sign-in in a browser cookie, and a longer list doesn't fit. Microsoft itself leaves the groups out
of a token that would hold more than 200. See Microsoft's
[Group overages](https://learn.microsoft.com/en-us/security/zero-trust/develop/configure-tokens-group-claims-app-roles#group-overages).

### Register the application

1. In the Azure portal, open **Microsoft Entra ID**, then **App registrations**, and select **New registration**.
2. Enter a **Name**. Keep **Supported account types** on **Single tenant only**.
3. Under **Redirect URI (optional)**, choose the platform **Web** and paste the setup's redirect address.
4. Select **Register**.
5. On **Overview**, copy **Application (client) ID** and **Directory (tenant) ID**.

### Create the client secret

1. Open **Certificates & secrets**, then **Client secrets**, and select **New client secret**.
2. Choose a time under **Expires**, and select **Add**. The default is 180 days, and the longest is 24 months.
3. Copy **Value** with its copy icon. Don't copy **Secret ID**, and don't mark the text by hand, because the column
   cuts it off.

Microsoft shows the value only until you leave the page. See Microsoft's
[Add a client secret](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials#add-a-credential-to-your-application).

**The secret expires.** After that day, nobody can sign in until Lockkeep has a new one. Write the day down. Before
it comes, create a new secret and replace the old one on [Keys](configuration-pages.md#keys). If it is too late and no
admin is signed in any more, [get back in](setup.md#get-back-in), and paste the new secret on **Sign-in**.

### Way 1: a groups claim

1. In the app registration, open **Token configuration** and select **Add groups claim**.
2. Tick **Security groups**. The portal then clears **All groups**.
3. Keep **Group ID** for the ID token, and select **Add**.
4. Open **Groups** in Microsoft Entra ID, and select **New group**. Choose the group type **Security**, and add
   yourself as a member.
5. Copy the **Object Id** of the group from the list of groups.

**Members of a group inside this group become admins too,** because Microsoft lists nested groups in the token. So
don't put a large group into it. See Microsoft's
[Configure group claims](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims).

In the setup, choose **Microsoft Entra ID**:

- **The provider's address (issuer)** is `https://login.microsoftonline.com/<tenant-id>/v2.0`, with your
  **Directory (tenant) ID**.
- **Client ID** is the **Application (client) ID**.
- **Client secret** is the **Value** that you copied.
- **Who may change settings**, in step 5, is the **Object Id** of the group, such as
  `00000000-0000-4000-8000-000000000001`. The name of the group doesn't work.

Microsoft describes the choices in
[Configure groups optional claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims#configure-groups-optional-claims).

### Way 2: App Roles

1. In the app registration, open **App roles** and select **Create app role**.
2. Enter a **Display name** and a **Description**. Choose **Users/Groups** under **Allowed member types**. Enter the
   **Value** `lockkeep-admin`. Select **Apply**.
3. On **Overview**, select the link beside **Managed application in local directory**.
4. Select **Assign users and groups**, then **Add user/group**. Choose yourself, and select **Assign**.

Without a paid plan, you can assign only single people. The portal says that groups aren't available for
assignment at that plan level.

In the setup, choose **Another provider**, because the choice **Microsoft Entra ID** has no field for the claim:

- **The provider's address (issuer)**, **Client ID** and **Client secret** are the same as in way 1.
- **Scopes** stays blank.
- **Groups claim** is `roles`.
- **Also ask the userinfo endpoint** stays unticked.
- **Who may change settings**, in step 5, is the **Value** of the role, `lockkeep-admin`.

If you move from way 1 to way 2 in a repair, the setup keeps the client secret. The token then has roles in place of
object IDs, and each setting that still names an object ID fits nobody. So replace the object IDs in **Who may use
Claude**, in the caps of groups on **Spend limits**, in policies and in the rows on **Who gets what**. Give each person a
role that these name.

Microsoft describes the roles in
[Add app roles to your application](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps).

### The first sign-in

Microsoft shows the page **Permissions requested**, with "View your basic profile" and "Maintain access to data you
have given it access to". Select **Accept**. An administrator can tick **Consent on behalf of your organization**
there, so that the other people aren't asked.

### Mistakes with Entra

The wrong secret and the long ID were seen. The other rows follow from the setup's own checks and from Microsoft's
pages.

| What you see | What to correct |
|---|---|
| "Sign-in could not be completed." The log has `invalid_client` and `AADSTS7000215: Invalid client secret provided` | Paste the whole **Value** of the secret, not its **Secret ID** |
| "Sign-in could not be completed." The log has `AADSTS7000222` | The secret has expired. [Create a new one](#create-the-client-secret) |
| The last setup page says that your provider sends the ID of a group, not its name | Enter the **Object Id** of the group on **People**, or use App Roles |
| The last setup page shows "Groups in your sign-in: None" | Way 1: add the groups claim, and check that you are a member of the group. Way 2: check that the role is assigned to you and that **Groups claim** is `roles`. If you are in more than 200 groups, use way 2 |
| "Your sign-in token is too large for a browser cookie" | You are in too many groups. Use way 2 |
| The console shows a long ID in place of your email address | Your account probably has no email address at Microsoft. The tested account had none, and its token had no `email`. If it has one, add `email` as an optional claim under **Token configuration**, which wasn't tried. Microsoft's [ID token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference#payload-claims) describes the claim |
| Microsoft's own page shows an error before you come back | Compare the redirect address of the app registration with the one in the setup. The platform must be **Web** |

## Keycloak

**Tested** on 2026-12-25 with Keycloak 26.8.4 and gateway 2.1.355, with the setup's choice **Keycloak** and a realm
role. Keycloak ran in development mode over plain HTTP, beside the [local stack](../dev/README.md). Not tried:
Keycloak over HTTPS, in production mode or behind a proxy, and lightweight access tokens. With a client role, the
role arrived in the list of groups on the last setup page, but the setup wasn't finished with one.

This guide uses Keycloak's roles, not its groups. The examples use the realm `example`, the client
`lockkeep` and the role `lockkeep-admins`.

### Create the realm and the client

1. In the admin console, select **Manage realms**, then **Create realm**. Enter the **Realm name** `example`, and
   select **Create**. Skip this step if you have a realm.
2. Open **Clients** and select **Create client**.
3. On **General settings**, keep the **Client type** **OpenID Connect**. Enter the **Client ID** `lockkeep`, and
   select **Next**.
4. On **Capability config**, turn **Client authentication** on. It is off by default. Keep **Standard flow**
   ticked, and select **Next**.
5. On **Login settings**, paste the setup's redirect address under **Valid redirect URIs**, and select **Save**.
6. Open the tab **Credentials**, and select the copy button beside **Client Secret**.

Keycloak describes the form in
[Creating an OpenID Connect client](https://www.keycloak.org/docs/latest/server_admin/#proc-creating-oidc-client_server_administration_guide).

### Create the role and send it in the token

1. Open **Realm roles** and select **Create role**. Enter the **Role name** `lockkeep-admins`, and select **Save**.
2. Open **Client scopes** and select `roles`. It can be on the second page of the list.
3. On the tab **Mappers**, select `realm roles`. Turn **Add to ID token** on, and select **Save**. It is off by
   default.

The mapper belongs to the client scope `roles`. So the change holds for every client of the realm that uses this
scope. Keycloak needs no setting for `offline_access`.

For a client role, turn **Add to ID token** on in the mapper `client roles` instead. See Keycloak's
[Role mappings in the token](https://www.keycloak.org/docs/latest/server_admin/#_oidc_token_role_mappings).

### Prepare each person

Do this for yourself and for everybody who will sign in:

1. Open **Users** and select the person. A new realm has nobody yet: select **Add user**, or **Create new user**, and
   enter a **Username**. After you save, open the tab **Credentials**, select **Set password**, and turn **Temporary**
   off if the person should keep that password. Your account for the admin console usually belongs to another realm.
2. On **Details**, turn **Email verified** on. It is off by default. **The gateway refuses a person whose email
   isn't marked as verified.** Also enter an **Email**.
3. Enter a first name and a last name. If one is blank, Keycloak asks for it at the first sign-in.
4. For an admin, open the tab **Role mapping** and select **Assign role**, then **Realm roles**. Tick
   `lockkeep-admins`, and select **Assign**.

### Enter it in the setup

Choose **Keycloak**:

- **The provider's address (issuer)** is the Keycloak address, followed by `/realms/` and the realm, such as
  `https://keycloak.example.com/realms/example`. A slash at the end is accepted. An address with `localhost` doesn't
  work: see [step 4 of the setup](setup.md#4-sign-in).
- **Client ID** is `lockkeep`.
- **Groups claim** is `/realm_access/roles` for realm roles, with the slash at the start. For client roles, it is
  `/resource_access/lockkeep/roles`, with your client ID in the middle.
- **Client secret** is the **Client Secret** that you copied.
- **Who may change settings**, in step 5, is the name of the role, `lockkeep-admins`.

**Never enter a default role of Keycloak as the admin group.** Every user of a realm has `default-roles-<realm>`,
`offline_access` and `uma_authorization`. The last setup page lists them among your groups. With one of them as the
admin group, everybody in the realm can change the settings of the gateway. If your own role is missing from that
list, assign the role to yourself in Keycloak. See Keycloak's
[Default roles](https://www.keycloak.org/docs/latest/server_admin/#_default_roles).

### Mistakes with Keycloak

Each row was tried.

| What you see | What to correct |
|---|---|
| "Sign-in could not be completed." The log has `id_token email is not verified` | Turn **Email verified** on for the person |
| "Sign-in could not be completed." The log has `unauthorized_client` and `Invalid client or Invalid client credentials` | Paste the **Client Secret** again on **Sign-in** |
| The last setup page shows "Groups in your sign-in: None" | Turn **Add to ID token** on in the mapper. Write the **Groups claim** as `/realm_access/roles`. Neither `realm_access/roles` nor `realm_access.roles` works |
| The last setup page lists only `offline_access`, `default-roles-example` and `uma_authorization` | Assign the role to yourself under **Role mapping**. Don't enter one of the three |
| The gateway can't start, and the last line of its output is `Realm does not exist` | Correct the name of the realm in **The provider's address (issuer)** |
| Keycloak's own page shows "Invalid parameter: redirect_uri" | Paste the setup's redirect address under **Valid redirect URIs** of the client |

## Pocket ID

**Tested** on 2026-12-25 with Pocket ID 3.4.0 and gateway 2.1.355, over HTTPS on Kubernetes, with the
setup's choice **Pocket ID**. A repair passed there on 2026-12-26, with two copies of the gateway. Not tried: a
sign-in without `groups`, the renewal of a session, and pasting the client secret in the setup. On Kubernetes, the
gateway gets that secret as a variable. The names of the menus and buttons below come from Pocket ID's documentation,
as it was on 2026-12-25. They weren't compared with Pocket ID's own screens.

### Add the client and the group

1. Open **Administration**, then **Clients**, and select **Add client**.
2. Enter a **Name**. Keep the **Client type** **Confidential**.
3. Paste the setup's redirect address under **Callback URL**, and select **Create client**.
4. Copy the **Client secret**. Pocket ID shows it once. For a new one, open the tab **Credentials** and select
   **Generate secret**.
5. Under **Connection details** on the tab **General**, copy the **Client ID** and the **Discovery URL**.
6. Open **Administration**, then **Groups**, and select **Add group**. Enter a **Friendly name**. Pocket ID fills in
   the **Name**. Select **Add group**, and add yourself on the tab **Members**.
7. Open each person who will sign in under **Users**, and tick **Email address is verified**. A new address starts
   unverified, unless **Treat new addresses as verified** is on under **Administration**, **Configuration**, **Email**
   (see [Proxy services](https://pocket-id.org/docs/guides/proxy-services)).
   **The gateway refuses a person whose email isn't marked as verified.**
8. Open the client again. A new client lets nobody sign in. On the tab **Access**, under **Who can sign in**, keep
   **Selected groups**, tick each group whose members may sign in, and select **Save**.

Pocket ID describes these steps in [Connect your first app](https://pocket-id.org/docs/setup/connect-an-app) and
[Users and groups](https://pocket-id.org/docs/setup/user-management).

### Enter it in the setup

Choose **Pocket ID**:

- **The provider's address (issuer)** is the `APP_URL` of Pocket ID, such as `https://id.example.com`. It is the
  **Discovery URL** without `/.well-known/openid-configuration`.
- **Client ID** and **Client secret** are the values that you copied.
- **Who may change settings**, in step 5, is the **Name** of the group, such as `admins`. The **Friendly name**
  doesn't work, because the token has the **Name**.

The setup asks Pocket ID for the scope `groups` by itself.

### During the sign-in

At the first sign-in, Pocket ID shows a page with what the application asks for. Leave `groups` ticked. A person who unticks it sends no
groups, and is then no admin. See Pocket ID's
[Scopes and claims](https://pocket-id.org/docs/guides/scopes-and-claims).

### Mistakes with Pocket ID

None of these rows was tried. They follow from Pocket ID's documentation and from the gateway's rules.

| What you see | What to correct |
|---|---|
| Pocket ID says that the `redirect_uri` is not registered for this client | Paste the setup's redirect address under **Callback URLs** of the client |
| Pocket ID says "You're not allowed to access this service." | On the tab **Access** of the client, tick a group that the person is in |
| The last setup page shows "Groups in your sign-in: None" | Pocket ID remembers your first answer. Revoke the application under **My apps** there, sign in again, and leave `groups` ticked |
| The last setup page lists your groups, but not the one that you entered | Enter the **Name** of the group on **People**, not its **Friendly name**. Or add yourself to the group |
| "Sign-in could not be completed." The log has `id_token email is not verified` | The gateway refuses a token that says that the email isn't verified. Select **Email address is verified** on the person's page in Pocket ID |

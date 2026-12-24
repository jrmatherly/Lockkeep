# Sign in and manage spend

The console has no login of its own. You sign in through the gateway, and the gateway checks each request
with your token. For the pages under **Configuration**, see [Which configuration page to use](configuration-pages.md).

## Who can sign in

You need to be in a group that both of these name:

- `admin.admin_groups` in `gateway.yaml`. The gateway uses it for the spend pages.
- `ADMIN_GROUP` in the console's environment. The console uses it to decide who may use its pages. Separate
  several groups with commas.

Set both to the same list. Write each group exactly as your identity provider puts it in the token. That is a
name for most providers, and an object ID for Microsoft Entra ID.

**`ADMIN_GROUP` is the only check on the configuration pages**, because they work on the console's own
database. Anybody in that group can change what every device gets.

Many providers list only direct membership in the token. If a member of a nested group lands on **Not
authorized**, add that person to the group directly, or have the provider send nested groups too.

## Sign in

1. Open the console and select **Sign in through the gateway**.
2. Select **Open verification page**, and check that both pages show the same code.
3. Sign in with your identity provider. The console page continues by itself.

A session lasts 8 hours, or until the gateway's token ends if that is sooner. If you remove someone from the
admin group, an open session keeps its access until then. Keep the console on a private network.

## The pages

| Page | What it shows |
|---|---|
| **Effective spend** | For each user, the cap that applies and the spend so far. The highlighted group is the one whose cap applies |
| **Spend limits** | Every cap. You can add and delete caps here |
| **Audit log** | Every change to a cap, with the person who made it. Reading a page isn't recorded |
| **Groups** | The groups that appear in a cap or in a user's token, with their members and spend. It reads the first 200 caps and 100 users, so a group that is missing may still exist |
| **Served models** | The models that the gateway serves now |

If the gateway can't be reached, or refuses a request, the page says so at the top. A `$0.00` under such a
message means that nothing was read.

## Caps

A cap is for the organization, a group or one user, and for a day, a week or a month. It takes effect on the
next request.

For each period, the gateway uses the user's own cap if there is one, then the group's, then the
organization's. For a user in several groups it takes the lowest group cap, or the highest if
`admin.group_limit_mode` is `max`.

## What a blocked user sees

The gateway refuses the request, says that the spend limit is reached, and gives the reset date. It adds the
text of `admin.blocked_message`, so write one that tells people what to do:

```yaml
admin:
  blocked_message: request an increase at https://access.example.com
```

To change it, import the new `gateway.yaml` on **Gateway config** and publish it. Anthropic documents caps in
[Claude apps gateway spend limits](https://code.claude.com/docs/en/claude-apps-gateway-spend-limits).

# Lockkeep

A web console for the [Claude apps gateway](https://code.claude.com/docs/en/claude-apps-gateway). Admins use
it to set spend caps and to change what the gateway serves to Claude Code and Claude Desktop.

> **This is version 0.2.** The config format can still change before version 1.0. An update keeps your data: see
> [Update to a new version](docs/setup.md#update-to-a-new-version).

![The page Effective spend: a table of users with their groups, spend, cap and status, such as Over
cap](docs/images/effective-spend.png)

## What it does

- **Versions.** Every change to the gateway's config is a numbered version with a diff. You can go back to an
  old one.
- **Safe publishing.** One gateway replica tries a new version first. If it doesn't become ready, it goes back
  to the previous config, and the other replicas never see the new one.
- **Checks.** The console refuses settings that are unsafe or can't work. It shows a warning for a setting
  that is less strict than the recommended one or no longer works, and leaves the choice to you.
- **Spend.** It shows what each person has spent, and sets caps for one user, each member of a group, or
  everybody.
- **Device settings.** It makes the files that connect Claude Code and Claude Desktop to your gateway, for Intune
  or another device manager.
- **No stored gateway key.** Admins sign in through the gateway, and the console uses their own token.

It works with any OpenID Connect sign-in provider and any model provider that the gateway supports.

**What was tried.** Sign-in with Microsoft Entra ID, Keycloak, Pocket ID and Dex, and real answers from a model
through a proxy that works like Anthropic's API. Every other sign-in provider and model provider is untested.
The device settings were tried with Intune, on one computer with Windows 11 and one Mac (a virtual machine).
[Connect devices to the gateway](docs/devices.md) says what wasn't tried there.

## Install it

You need these things:

- A computer with Docker.
- A sign-in provider that supports OpenID Connect, with a group for the admins.
- A model provider: Anthropic, Amazon Bedrock, Google Cloud or Microsoft Foundry.

Get the code, and run one command in its folder. It prints two addresses and a setup code, and the rest happens
in the browser. [Set up a new install](docs/setup.md) explains each step.

```bash
git clone --branch v0.2.0 https://github.com/jrmatherly/Lockkeep.git
cd Lockkeep
./install.sh
```

![The step Model providers of the setup, with one provider added and buttons to add
another](docs/images/setup.png)

**Without any account.** To look around first, follow [Run the whole stack on your machine](dev/README.md). It
has its own sign-in provider. You need Docker and [uv](https://docs.astral.sh/uv/).

**On Kubernetes.** The folder `kubernetes/` has manifests for the console and two copies of the gateway.
[Install on Kubernetes](docs/kubernetes.md) is their guide, and says what was tried.

## What isn't there yet

- An install with Docker on Linux or Windows that somebody tried. The install guide was tested on a Mac.
- A Helm chart. `kubernetes/` has plain manifests.
- The Office service, which configures the Claude add-in for Microsoft 365. The console's Fleet lane page
  already has its settings.

## What is in the repository

| Folder | What it is |
|---|---|
| `app/` | The console, a Python web application |
| `gateway/` | An image that runs the gateway and tries new versions. [More](gateway/README.md) |
| `docs/` | The guides below |
| `kubernetes/` | The manifests for a cluster. [More](docs/kubernetes.md) |
| `dev/` | The whole stack on one machine. [More](dev/README.md) |

The guides:

- [Set up a new install](docs/setup.md)
- [Set up Microsoft Entra ID, Keycloak or Pocket ID](docs/providers.md)
- [Install on Kubernetes](docs/kubernetes.md)
- [Connect devices to the gateway](docs/devices.md)
- [Sign in and manage spend](docs/console.md)
- [Which configuration page to use](docs/configuration-pages.md)
- [Publish a configuration](docs/publish-runbook.md)
- [Export API](docs/export-api-contract.md)

## Settings

| Variable | Required | Meaning |
|---|---|---|
| `GATEWAY_BASE_URL` | yes | The address at which the console reaches the gateway. It can differ from the public one |
| `SESSION_SECRET_KEY` | yes | A long random value that signs the session cookie |
| `PUBLIC_URL` | in production | The console's own `https://` address. With it, browsers send the cookie over HTTPS only. The setup pages and **Keys** take forms only from this address and from `localhost`, and keys only if it starts with `https://` or from `localhost`. For every other form, see [Forms from another site](docs/console.md#forms-from-another-site) |
| `CONTROL_PLANE_DATABASE_URL` | for the configuration pages | A PostgreSQL address |
| `CONTROL_PLANE_TOKEN` | with the database | The token that the gateway's supervisor uses |
| `CONTROL_PLANE_EXPORT_TOKEN` | for the export and the Office service | A read-only token. It must differ from the one above |
| `SECRETS_DIR` | no | The folder for keys that are pasted into the console. The console's image has `/secrets` for this. Mount the same folder in the gateway at `/secrets`, read-only. A new named volume gets the right permissions from the image. Any other folder must be writable by user 10001 and have group 1000 and the setgid bit (`chown 10001:1000`, `chmod 2750`) |
| `SETUP_TOKEN` | no | The code that opens the setup pages, of a new install and of a repair with `SETUP_REOPEN`, with at least 16 characters. Without it, the console makes a new code at each start and writes it to its log while the setup is open |
| `SETUP_REOPEN` | no | A new value, such as today's date, opens a finished setup again at the next start, to repair the sign-in and the admin groups, or to go back to an earlier version. The setup code opens the pages. When the gateway accepts an admin, the console stores the value, and the same one opens nothing again, unless you restore a database from before the repair. See [Get back in](docs/setup.md#get-back-in) |
| `GROUP_NAMES` | no | Display names for group IDs, as JSON |
| `HOST`, `PORT` | no | Where the console listens: `0.0.0.0` and `8080`. The image's health check always asks port 8080 |
| `DEVICE_POLL_INTERVAL_SECONDS` | no | The seconds between two checks of a running sign-in, when the gateway names no interval: 5 |

Run one copy of the console, because a sign-in that is in progress is kept in its memory. Keep the console on
a private network.

## Get help and take part

- **A question or a bug.** Open an [issue](https://github.com/jrmatherly/Lockkeep/issues). Remove keys, names
  and addresses from what you paste, because issues are public.
- **A security problem.** Don't open an issue. [SECURITY.md](SECURITY.md) says how to report it in private.
- **A change of your own.** [CONTRIBUTING.md](CONTRIBUTING.md) says how to run the tests and what a pull
  request needs.

## Similar projects

- [AWS's governance sample](https://github.com/aws-samples/sample-governance-for-claude-apps-gateway-on-aws)
  has an admin console for the gateway on AWS.
- [Anthropic's Enterprise Admin Console](https://claude.com/docs/third-party/claude-desktop/admin-console)
  manages Claude Desktop and Claude Code settings. Anthropic hosts it, and it doesn't run a gateway.

This project runs on any platform that runs containers.

## License

Apache License 2.0. See [LICENSE](LICENSE). Part of the console started from an
[AWS sample](https://github.com/aws-samples/sample-claude-apps-gateway-on-aws). [NOTICE](NOTICE) lists what
came from other projects.

This project isn't affiliated with Anthropic. Claude is a trademark of Anthropic.

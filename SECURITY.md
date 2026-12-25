# Security

## Report a problem

Report a security problem in private. Don't open an issue or a pull request for it, because both are public.

1. Open the tab [**Security**](https://github.com/jrmatherly/Lockkeep/security) of the repository.
2. Select **Report a vulnerability**.
3. Say what an attacker can do, which version you use, and how to see the problem. Replace real keys, names
   and addresses with example values.

A problem in the Claude apps gateway itself, in Claude Code or in Claude Desktop belongs to Anthropic. Report
it there.

## Which version gets fixes

Only the newest version gets fixes. That is the latest release, or the branch `main` while there is no release.

## What Lockkeep protects

- **The console stores no credential for the gateway.** Each call to the gateway uses the token of the admin
  who is signed in, and the gateway checks that token.
- **Once the setup is closed, only admins change the config.** The configuration pages need a sign-in through
  the gateway, with a group that the active version names as an admin group.
- **A config is meant to hold no secret.** It holds a reference to a variable or to a file, and the console
  refuses a literal value in a field for a secret. A key that you paste goes into a file that only the
  console's user and the gateway's group can read. No page shows it again.
- **Every change of the config is a version.** One gateway replica tries a new version first. **Recent
  changes** on **Gateway config** shows who published it. What the setup publishes is recorded as `setup`,
  because nobody is signed in there. The page **Audit log** shows the changes to spend limits.
- **The setup needs the setup code.** The setup pages open only for somebody who has the code, which has at
  least 16 characters. They close when the gateway accepts an admin.
- **Forms come from the console's own address.** The console refuses a form that another site sends with your
  session.
- **The console and the gateway run without root,** and their own files are read-only.
- **The install with Docker listens on the computer itself only.** On Linux, this needs Docker Engine 28 or
  later. With an older one, [computers in the same network can reach
  it](https://docs.docker.com/engine/network/port-publishing/).

## What it doesn't protect against

- **Somebody who takes over the running console.** This person can change what every device gets, including
  programs that run on people's computers, and use the tokens of admins who are signed in. The console can
  also read the key files that it wrote, and it has full access to the database that it shares with the
  gateway.
- **Somebody who can read the folder with the keys.** The files aren't encrypted.
- **Somebody who has `.env` or a backup,** or on Kubernetes the Secrets or the folder that you made them from.
  They hold the keys that sign the console's sessions and the gateway's tokens. With them, a person who can
  reach the console or the gateway can act as any user or admin. They also hold the password of the database,
  and can hold the keys of your providers.
- **A secret in the wrong field.** The console can't recognize every secret that somebody writes into another
  field, such as a notice or the query of an address. Everybody who can read the config then sees it.
- **An admin.** Anybody in an admin group can change what every device gets, including programs that run on
  people's computers. On the configuration pages, the console's own check is the only one, because these pages
  change the console's database and not the gateway.
- **A stolen session.** The session cookie holds the admin's token for the gateway. A copy of it works as long
  as that token, also after the admin signs out or leaves the admin group.
- **Somebody who guesses the setup code while the setup is open.** The console doesn't limit the number of
  tries, so keep the code long and random. `./install.sh` creates such a code.
- **An open network.** The console and the gateway answer over plain HTTP, on Kubernetes also between the
  pods. There, every pod in the cluster can reach both, unless you add a NetworkPolicy. Put a proxy or an
  ingress with HTTPS in front, let only admins reach the console, and refuse each path of the console that
  starts with `/internal/`. [What your ingress must do](docs/kubernetes.md#what-your-ingress-must-do) lists
  the other rules for Kubernetes.
- **Reads.** The logs record changes, not who looked at a page.

A report about one of these limits is still welcome if you see a way to do better.

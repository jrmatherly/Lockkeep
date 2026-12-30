# Install on Kubernetes

You will run the console and two copies of the gateway from the manifests in [`kubernetes/`](../kubernetes/), and finish
the setup in a browser. [Set up a new install](setup.md) explains each question of the setup. This guide says what is
different on Kubernetes. To try Lockkeep on one computer, use that guide alone.

**What was tried:**

- In a local cluster (kind) with a small proxy in front: the setup, a new key, a rollout of rebuilt images of the same
  version, a repair and a restore.
- In a real cluster, with HTTPS, a private registry, and manifests adapted from these and applied from Git: the setup,
  and an update of the console and of both gateways. With both copies of the gateway running: a publish, a rollback,
  a sign-in test and a repair. Claude Code got answers from a real model, through a proxy that works like Anthropic's API.

**Not tried:** a complete restore in the real cluster, an update to a version that changes the
database, the ingress of a cloud, and a key file from Google.

## Before you start

You need these things:

- **The sign-in provider, the admin group and the model provider** that [the other guide](setup.md#before-you-start)
  lists.
- **A PostgreSQL database,** version 11 or later. The manifests don't have one. Create an empty database whose owner is
  a user of its own. The console and the gateway share it, and each creates its own tables:

  ```sql
  CREATE ROLE lockkeep LOGIN PASSWORD 'replace-me';
  CREATE DATABASE lockkeep OWNER lockkeep;
  ```

  If the second command fails because you must be able to `SET ROLE`, run `GRANT lockkeep TO CURRENT_USER;` and repeat
  it. Use only letters and digits in the password, because it becomes a part of an address. `openssl rand -hex 24`
  prints such a password.
- **A private container registry** that your cluster can pull from.
- **Two names with HTTPS certificates,** such as `https://gateway.example.com` for the gateway and
  `https://lockkeep.example.com` for the console. The manifests have no Ingress, because it depends on your cluster.
  [What your ingress must do](#what-your-ingress-must-do) lists the rules.
- **Docker, `git` and `kubectl`** on your own computer.

## 1. Build the gateway image

**Push this image only to a private registry.** It holds Anthropic's `claude` program, which only Anthropic may publish.
So nobody can give you a finished image, and you build it from Anthropic's download:

```bash
git clone --branch v0.1.2 https://github.com/jrmatherly/Lockkeep.git
cd Lockkeep
IMAGE=registry.example.com/gateway-supervisor:$(git rev-parse --short HEAD)
docker build --platform linux/amd64 --label org.opencontainers.image.source= -t "$IMAGE" gateway
docker push "$IMAGE"
echo "$IMAGE"
```

- Write your own registry in place of `registry.example.com`.
- If your nodes have ARM processors, write `linux/arm64`.
- The empty label matters on `ghcr.io`. The label names this public repository otherwise, and GitHub can then
  let everybody who can read the repository pull your image. Check on GitHub that the package is private.

## 2. Write your settings

Keep your settings in a folder of their own beside `Lockkeep`. An update then doesn't touch them. Run each command of
this guide in the folder `Lockkeep`.

```bash
mkdir -p ../lockkeep-config
(umask 077; cp kubernetes/secrets.example.yaml ../lockkeep-config/secrets.yaml)
```

Open `../lockkeep-config/secrets.yaml` and replace each `replace-me`:

| Name | Value |
|---|---|
| `SESSION_SECRET_KEY`, `CONTROL_PLANE_TOKEN`, `SETUP_TOKEN`, `GATEWAY_JWT_SECRET` | Run `openssl rand -hex 32` once for each |
| `CONTROL_PLANE_DATABASE_URL`, `GATEWAY_POSTGRES_URL` | The same address for both, such as `postgresql://lockkeep:<password>@postgres.example.com:5432/lockkeep` |

If your database accepts only TLS, as many managed ones do, add `?sslmode=require` to the end of both addresses. The
console connects without it, but the gateway doesn't. This encrypts the connection, but doesn't check the certificate of
the database.

`grep replace-me ../lockkeep-config/secrets.yaml` must print nothing. Lockkeep can't always tell that you forgot one.

Don't commit this file, and don't show it to anybody. It holds every key of the install.

Then create `../lockkeep-config/kustomization.yaml`:

```yaml
namespace: lockkeep
resources:
  - ../Lockkeep/kubernetes
  - secrets.yaml
images:
  - name: registry.example.com/gateway-supervisor
    newName: registry.example.com/gateway-supervisor
    newTag: "0123abc"
patches:
  - patch: |
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: console
      spec:
        template:
          spec:
            containers:
              - name: console
                env:
                  - name: PUBLIC_URL
                    value: https://lockkeep.example.com
```

- `newName` and `newTag` are the two parts of the name that step 1 printed. Leave `name` as it is, because the
  manifests have that name. Keep the quotation marks, because a tag can consist of digits only.
- `PUBLIC_URL` is the address of the console, exactly as people type it in the browser.
- The same place takes [the console's other settings](../README.md#settings). For
  [the gateway's](../gateway/README.md#environment), add a second patch, for the Deployment `gateway`.

## 3. Start it and open the setup

1. Create the namespace:

   ```bash
   kubectl create namespace lockkeep
   ```

2. If your registry asks for a login that your cluster doesn't have, store one. Write your own user name in place of
   `example`. After `read`, paste a token that may only pull images, and press Enter:

   ```bash
   read -rs TOKEN
   kubectl -n lockkeep create secret docker-registry registry-login --docker-server=registry.example.com \
     --docker-username=example --docker-password="$TOKEN"
   kubectl -n lockkeep patch serviceaccount default -p '{"imagePullSecrets": [{"name": "registry-login"}]}'
   ```

3. Start the console and the gateway:

   ```bash
   kubectl apply -k ../lockkeep-config
   kubectl -n lockkeep rollout status deployment/console --timeout=3m
   kubectl -n lockkeep get pods
   ```

   The console gets ready. **Both gateway pods show `Running` and `0/1`, and that is right.** They have no config until
   the setup has published one, and wait for it. Their log says `no active version and no fallback`.

   A tool that waits until everything is ready, such as Helm with `--wait`, Flux or Argo CD, reports the gateway as
   failed until then, and may undo the install. Turn off its waiting for the gateway until the setup is done.

4. Lead your two names to the Services `gateway` and `console`, both on port 8080, as
   [What your ingress must do](#what-your-ingress-must-do) says.
5. Open `https://lockkeep.example.com/setup` and enter the setup code. It is the value of `SETUP_TOKEN` in
   `secrets.yaml`.
6. Answer the questions, as [Set up a new install](setup.md#3-organization) describes from step 3 on. On
   **Organization**, enter the gateway's `https://` address and fill in **Proxies in front of the gateway**.

If a pod doesn't start, see [When a pod doesn't start](#when-a-pod-doesnt-start).

## 4. Add the keys

On Kubernetes, the setup has no field for a key. The gateway gets its keys as environment variables from the Secret
`gateway-keys`, and the console never sees them. The step **Keys** shows that Secret with the names that are still
missing, such as `OIDC_CLIENT_SECRET`.

1. Copy the missing names from the page into the Secret `gateway-keys` in `../lockkeep-config/secrets.yaml`, below the
   two names that are there. Fill in their values. **Don't replace the whole Secret with the one from the page.** The
   page also lists `GATEWAY_JWT_SECRET` and `GATEWAY_POSTGRES_URL`, which you have filled in already. If a key is a
   file, do [A key file from Google](#a-key-file-from-google) now.
2. Give the gateway the new settings. The first command stops it, and the second one starts it again:

   ```bash
   kubectl -n lockkeep scale deployment/gateway --replicas=0
   kubectl apply -k ../lockkeep-config
   ```

   Don't use `kubectl rollout restart` here. It waits until a new pod is ready, and none gets ready before the setup has
   published a version.
3. In the browser, select **Continue**. The page still lists the names, because it can't see the gateway's variables.
   Then select **Start the gateway with these answers**. When the gateway runs with your answers,
   `kubectl -n lockkeep get pods` shows one pod as `1/1`, and the other one follows within a minute.
4. Select **Sign in to finish**, and go on as in [step 8 of the other guide](setup.md#8-start-the-gateway-and-sign-in).
   In place of its `docker compose logs` command, use this one:

   ```bash
   kubectl -n lockkeep logs -l app=gateway --tail=-1 | grep "token exchange failed"
   ```

5. Go on with [What to do next](setup.md#what-to-do-next). If a key is wrong, [change it](#change-a-key) in the Secret.

If the page says `undefined env var in config`, the name after it is missing in `gateway-keys`. Add it, repeat step 2,
and start the gateway again.

### A key file from Google

For Google Workspace, and for Vertex AI with a key file, the variable holds the path of the file inside the gateway, not
its content. So write `/google/key.json` as its value.

1. Save the file as `key.json` in `../lockkeep-config`.
2. Add this at the end of `kustomization.yaml` there. It makes a Secret from the file:

   ```yaml
   secretGenerator:
     - name: google-key
       files:
         - key.json
   ```

3. Add this entry under `patches`:

   ```yaml
     - patch: |
         apiVersion: apps/v1
         kind: Deployment
         metadata:
           name: gateway
         spec:
           template:
             spec:
               containers:
                 - name: gateway
                   volumeMounts:
                     - name: google-key
                       mountPath: /google
                       readOnly: true
               volumes:
                 - name: google-key
                   secret:
                     secretName: google-key
   ```

If you use both Google services with two accounts, add the second file in the same way, under another name.

### A role in your cloud

If the gateway signs in to your cloud with a role and has no key, connect that role to the Kubernetes service account
`default` in the namespace `lockkeep`, as your cloud describes. The gateway's pods use that account. This wasn't tried.

## What your ingress must do

| For | Rule |
|---|---|
| Both names | End HTTPS with a certificate that people's computers trust, and pass requests on to port 8080 of the Service |
| Both names | Lead only to private addresses. Claude Code refuses a gateway with a public address, except [in a block that you own](https://code.claude.com/docs/en/claude-apps-gateway#allow-a-gateway-on-public-address-space-you-own) |
| The gateway | Write the address of each connection at the end of the `X-Forwarded-For` header. Don't only pass on what the person's computer sent |
| The gateway | Use a certificate that lasts for months. Claude Code remembers the exact certificate, so everybody has to enter `/login` again after each renewal. [Use an https address](setup.md#use-an-https-address) says more |
| The gateway | Don't send a request a second time after the gateway has received it. A repeated question to a model costs twice, and a repeated sign-in code fails. Envoy does this with a retry on `reset` |
| The gateway | Don't redirect `/oauth/device_authorization` and `/oauth/token`, not even from HTTP to HTTPS. Claude Code doesn't follow a redirect there |
| The gateway | Keep a silent connection open for at least 60 seconds. While a model thinks, only short pings pass |
| The gateway | Don't end a long answer while data flows. GKE Ingress ends each one after 30 seconds, unless you raise `timeoutSec` |
| The gateway | Let requests of up to 32 MB pass. Some proxies refuse more than 1 MB, unless you raise their limit |
| The console | Wait at least 60 seconds for an answer. A test on **Served models** can take that long, and GKE Ingress stops after 30 seconds, unless you raise `timeoutSec` |
| The console | Don't send a request a second time after the console has received it. A repeated **Test every model** sends every test message again, and each one costs tokens |
| The console | Let only admins reach it. Whoever controls the console can change what runs on people's computers |
| The console | Refuse every path that starts with `/internal/`. The gateway pods reach it inside the cluster. An [export job](export-api-contract.md) then has to run in the cluster too, with the address `http://console:8080` |

The rules about private addresses, redirects and silent connections come from
[Anthropic's guide](https://code.claude.com/docs/en/claude-apps-gateway-deploy#configure-your-load-balancer-or-ingress).
The 32 MB are the gateway's own limit, `max_request_bytes` in
[its configuration](https://code.claude.com/docs/en/claude-apps-gateway-config).

**Proxies in front of the gateway** (`trusted_proxies` in the config) needs the addresses from which your ingress
reaches the gateway's pods. Without them, the gateway counts all people as one, and they share one limit on sign-ins.
Often, these are the addresses of the ingress controller's pods. They change, so enter the range that your cluster gives
to pods. Never enter a range that people's computers are in.

After somebody has signed in, `client_ip` in the gateway's log should be the address of that person's computer:

```bash
kubectl -n lockkeep logs -l app=gateway --tail=-1 | grep session.mint
```

If it is the address of the ingress, correct `trusted_proxies`: on **Gateway config**, open the active version, copy its
YAML without the `managed:` block, write the right range, import it, and publish the draft.

## Change a key

Keys come from `gateway-keys`, so the page **Keys** can't replace one. Change the value in `secrets.yaml`, and restart
the gateway:

```bash
kubectl apply -k ../lockkeep-config
kubectl -n lockkeep rollout restart deployment/gateway
kubectl -n lockkeep rollout status deployment/gateway --timeout=10m
```

One pod restarts after the other, so the gateway keeps answering. Only a request that is still open 30 seconds after its
pod was told to stop is cut. [Stopping](../gateway/README.md#stopping) says how to give long answers more time.

**A new model provider needs a new key.** Add it to `gateway-keys` under a name of your own, such as `SECOND_API_KEY`,
and run the same commands. Then do step 1 of [Add a key](configuration-pages.md#add-a-key) with `${SECOND_API_KEY}` as
the value of `api_key`, import the YAML on **Gateway config**, and publish the draft.

**After a change in the Secret `lockkeep`,** such as a new password of the database, also restart the console:

```bash
kubectl -n lockkeep rollout restart deployment/console
```

After pods were replaced, the old ones stay in the table **Gateway pods** and get `stale` after 10 minutes. If you
publish a version in that time, a [test of the sign-in](publish-runbook.md#change-the-sign-in) counts only when they are
`stale`.

## Update it

1. [Back it up](#back-it-up). A new console or gateway can change the database when it starts, and an older one may not
   work with it afterwards. The next backup replaces this one, so keep a copy of it. Copy the folder `lockkeep-config`
   too, because step 4 changes it. Also write down the version that you have now, which `git describe --tags --always` prints.
2. Read the [release notes](https://github.com/jrmatherly/Lockkeep/releases) of each version after yours. Then get the
   new code. Write the newest version that isn't a pre-release in place of `v0.2.0`:

   ```bash
   git fetch --tags
   git checkout v0.2.0
   ```

3. Build and push the gateway image with the last four commands of [step 1](#1-build-the-gateway-image), from `IMAGE=`
   on. It gets a new tag.
4. Write the new tag into `../lockkeep-config/kustomization.yaml`. The version of the published console image comes with
   the code. If you built the console image yourself, the file has an entry for `ghcr.io/jrmatherly/lockkeep`. Delete the
   entry to use the published image. To keep your own, build it again with `docker build --platform linux/amd64 -t <image> .`,
   push it, and write its new tag into the entry.
5. Start the new version:

   ```bash
   kubectl apply -k ../lockkeep-config
   kubectl -n lockkeep rollout status deployment/console --timeout=3m
   kubectl -n lockkeep rollout status deployment/gateway --timeout=10m
   ```

The console is away for some seconds. The gateway keeps one pod running, as in [Change a key](#change-a-key).

**To go back to an older version, you need the backup from step 1.** You lose every change since that backup, also the
recorded spend. Run `git checkout` with the version that you wrote down, and then [bring the backup back](#back-it-up).

## Back it up

Two things belong to a backup: the database and the folder `lockkeep-config`. **Protect the backup like the keys
themselves,** because the folder holds them.

```bash
(umask 077; pg_dump -h postgres.example.com -U lockkeep -d lockkeep -Fc -f ../lockkeep.dump)
```

`pg_dump` comes with PostgreSQL. It must not be older than your server, and your computer must reach the database. The
command asks for the password.

To bring the backup back:

1. If Lockkeep still runs, stop it, so that nothing writes to the database:

   ```bash
   kubectl -n lockkeep scale deployment/console deployment/gateway --replicas=0
   ```

2. Create an empty database with a new name. On a new server, create the user first, as in
   [Before you start](#before-you-start):

   ```sql
   CREATE DATABASE lockkeep2 OWNER lockkeep;
   ```

3. Fill it from the backup:

   ```bash
   pg_restore -h postgres.example.com -U lockkeep -d lockkeep2 --no-owner ../lockkeep.dump
   ```

4. Take the folder `lockkeep-config` from the backup. In its `secrets.yaml`, write the address of the new database into
   `CONTROL_PLANE_DATABASE_URL` and `GATEWAY_POSTGRES_URL`. Your next backup needs the new name too.
5. In a new cluster, do steps 1 and 2 of [Start it](#3-start-it-and-open-the-setup).
6. Start Lockkeep:

   ```bash
   kubectl apply -k ../lockkeep-config
   ```

## Get back in

If a mistake locks out every admin, you can open the setup again. You need access to the cluster:

1. Restart the console with today's date in `SETUP_REOPEN`:

   ```bash
   kubectl -n lockkeep set env deployment/console SETUP_REOPEN="$(date +%F)"
   kubectl -n lockkeep rollout status deployment/console --timeout=3m
   ```

   If you repair it twice on one day, write another value, such as `2027-01-31-b`. If Flux or Argo CD manages the
   install, set the value in Git instead, because the tool can undo a change made with `kubectl`.
2. Open `https://lockkeep.example.com/setup`, and enter the value of `SETUP_TOKEN` in `secrets.yaml`. If a login in front
   of the console locks you out too, go around it:

   ```bash
   kubectl -n lockkeep port-forward deployment/console 8090:8080
   ```

   Then open `http://localhost:8090/setup` in Chrome or Firefox. Safari stays on the page for the code, because it doesn't
   send the console's cookie to an address without HTTPS.
3. Go on with step 3 of [Get back in](setup.md#get-back-in). If the repair needs a new client secret, change
   `OIDC_CLIENT_SECRET` as in [Change a key](#change-a-key) first. **Sign in to finish** then appears about 10 minutes
   later, because the console still counts the old pods.

The value can stay on the console. Only a new value opens the setup again. Remove the value before you restore a database
from before the repair, or it opens the setup once more.

## When a pod doesn't start

`kubectl -n lockkeep get pods` shows one of these:

| Status | Reason |
|---|---|
| `ImagePullBackOff` | The cluster can't pull the image. For the gateway, check `newName` and `newTag`, and the login of step 3. For the console, check that the cluster can reach `ghcr.io` |
| `CreateContainerConfigError` | A Secret or a name in it is missing. `kubectl -n lockkeep get events --field-selector type=Warning` names it |
| `CrashLoopBackOff` | The container stops. `kubectl -n lockkeep logs -l app=console --tail=100` says why, or `app=gateway` for the gateway. A `SETUP_TOKEN` needs at least 16 characters |
| `Running`, `0/1`, for the console | The console can't open its database. Its log says why |
| `Running`, `0/1`, for the gateway | Right before the setup has published a version. Later, the gateway can't reach its database or has no config: see [Recovery](../gateway/README.md#recovery) |
| `ContainerCreating` for minutes | A file or a Secret for a mount is missing. The same command as for `CreateContainerConfigError` names it |

A pod keeps the settings and the registry login that it started with. After a correction, start it again:

- **The console:**

  ```bash
  kubectl apply -k ../lockkeep-config
  kubectl -n lockkeep delete pod -l app=console
  ```

- **The gateway, if no pod is `1/1`:** do step 2 of [Add the keys](#4-add-the-keys).
- **The gateway, if one pod is `1/1`:** leave that one alone, because people use it. Run `kubectl apply`, and delete
  only the other pod by its name.

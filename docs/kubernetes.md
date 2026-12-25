# Install on Kubernetes

The console image `ghcr.io/jrmatherly/lockkeep` exists from the first release on. Before that, build it yourself:
[step 1](#1-build-the-gateway-image) says how.

You will run the console and two copies of the gateway from the manifests in [`kubernetes/`](../kubernetes/), and finish
the setup in a browser. [Set up a new install](setup.md) explains each question of the setup. This guide says what is
different on Kubernetes. To try Lockkeep on one computer, use that guide alone.

**What was tried:** the setup, a new key, a rollout of new images, a repair and a restore, in a local cluster (kind)
with a small proxy in front. **Not tried:** an update between two versions, a private registry, the ingress of a cloud,
a key file from Google, and an answer from a real model.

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

  Use only letters and digits in the password, because it becomes a part of an address. `openssl rand -hex 24` prints
  such a password.
- **A private container registry** that your cluster can pull from.
- **Two names with HTTPS certificates,** such as `https://gateway.example.com` for the gateway and
  `https://lockkeep.example.com` for the console. The manifests have no Ingress, because it depends on your cluster.
  [What your ingress must do](#what-your-ingress-must-do) lists the rules.
- **Docker, `git` and `kubectl`** on your own computer.

## 1. Build the gateway image

**Push this image only to a private registry.** It holds Anthropic's `claude` program, which only Anthropic may publish.
So nobody can give you a finished image, and you build it from Anthropic's download:

```bash
git clone https://github.com/jrmatherly/Lockkeep.git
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

**Before the first release,** build the console image from the same folder, and push it to your registry too:

```bash
IMAGE=registry.example.com/lockkeep:$(git rev-parse --short HEAD)
docker build --platform linux/amd64 -t "$IMAGE" .
docker push "$IMAGE"
echo "$IMAGE"
```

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
| `SESSION_SECRET_KEY`, `CONTROL_PLANE_TOKEN`, `SETUP_TOKEN`, `GATEWAY_JWT_SECRET` | Run `openssl rand -hex 24` once for each |
| `CONTROL_PLANE_DATABASE_URL`, `GATEWAY_POSTGRES_URL` | The same address for both, such as `postgresql://lockkeep:<password>@postgres.example.com:5432/lockkeep` |

If your database accepts only TLS, as many managed ones do, add `?sslmode=require` to the end of both addresses. The
console connects without it, but the gateway doesn't.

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
- **If you built the console image yourself,** add it to `images`, with the tag that you built:

  ```yaml
    - name: ghcr.io/jrmatherly/lockkeep
      newName: registry.example.com/lockkeep
      newTag: "0123abc"
  ```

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
   page also lists `GATEWAY_JWT_SECRET` and `GATEWAY_POSTGRES_URL`, which you have filled in already.
2. Give the gateway the new variables:

   ```bash
   kubectl apply -k ../lockkeep-config
   kubectl -n lockkeep delete pod -l app=gateway
   ```

   Delete the pods here. `kubectl rollout restart` waits until a new pod is ready, and none gets ready before the setup
   has published a version.
3. In the browser, select **Continue**, and then **Start the gateway with these answers**. When the gateway runs with
   your answers, `kubectl -n lockkeep get pods` shows one pod as `1/1`, and the other one follows within a minute.
4. Select **Sign in to finish**, and go on as in [step 8 of the other guide](setup.md#8-start-the-gateway-and-sign-in).

If the page says `undefined env var in config`, the name after it is missing in `gateway-keys`. Add it, repeat step 2,
and start the gateway again.

For Google Workspace, and for Vertex AI with a key file, the variable holds the path of the file inside the gateway, not
its content. Put the file into a Secret of its own:

```bash
kubectl -n lockkeep create secret generic google-key --from-file=key.json
```

Then add this entry under `patches`. The value of the variable is `/google/key.json`:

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

## What your ingress must do

| For | Rule |
|---|---|
| Both names | End HTTPS with a certificate that people's computers trust, and pass requests on to port 8080 of the Service |
| Both names | Lead only to private addresses. Claude Code refuses a gateway with a public address. Whoever controls the console can change what runs on people's computers, so let only admins reach it |
| The gateway | Add each person's address to the `X-Forwarded-For` header |
| The gateway | Don't redirect the addresses that people sign in with, not even from HTTP to HTTPS. Claude Code doesn't follow a redirect there |
| The gateway | Keep a silent connection open for longer than 15 seconds, better for 60. While a model thinks, only a short ping passes, about every 15 seconds |
| The gateway | Don't end a long answer while data flows. GKE Ingress ends each one after 30 seconds, unless you raise `timeoutSec` |
| The gateway | Let requests of up to 32 MB pass. ingress-nginx refuses more than 1 MB, unless you raise `proxy-body-size` |
| The console | Refuse every path that starts with `/internal/`. Only the gateway pods need it, and they reach the console inside the cluster |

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

If it is the address of the ingress, correct `trusted_proxies` as in step 3 of
[After the setup](setup.md#after-the-setup).

## Change a key

Keys come from `gateway-keys`, so the page **Keys** can't replace one. Change the value in `secrets.yaml`, and restart
the gateway:

```bash
kubectl apply -k ../lockkeep-config
kubectl -n lockkeep rollout restart deployment/gateway
kubectl -n lockkeep rollout status deployment/gateway --timeout=10m
```

One pod restarts after the other, so the gateway keeps answering. Only a request that is still open 20 seconds after its
pod was told to stop is cut.

**A new model provider needs a new key.** Add it to `gateway-keys` under a name of your own, such as `SECOND_API_KEY`,
and run the same commands. Then write `${SECOND_API_KEY}` in place of the key on **Gateway config**, and publish.

After pods were replaced, the old ones stay in the table **Gateway pods** and get `stale` after 10 minutes. If you
publish a version in that time, a [test of the sign-in](publish-runbook.md#change-the-sign-in) counts only when they are
`stale`.

## Update it

1. [Back it up](#back-it-up). A new console can change the database when it starts, and an older one may not work with
   it afterwards.
2. Get the new code with `git pull`.
3. Build and push the gateway image as in [step 1](#1-build-the-gateway-image). It gets a new tag. If you build the
   console image yourself, build it again too.
4. Write each new tag into `../lockkeep-config/kustomization.yaml`. If you use the published console image, its version
   comes with the code.
5. Start the new version:

   ```bash
   kubectl apply -k ../lockkeep-config
   kubectl -n lockkeep rollout status deployment/console --timeout=3m
   kubectl -n lockkeep rollout status deployment/gateway --timeout=10m
   ```

The console is away for some seconds. The gateway keeps one pod running, as in [Change a key](#change-a-key).

## Back it up

Two things belong to a backup: the database and the folder `lockkeep-config`. **Protect the backup like the keys
themselves,** because the folder holds them.

```bash
(umask 077; pg_dump -h postgres.example.com -U lockkeep -d lockkeep -Fc -f ../lockkeep.dump)
```

`pg_dump` asks for the password. It must not be older than your PostgreSQL server.

To bring it back, create a new, empty database, as in [Before you start](#before-you-start). If Lockkeep still runs,
stop it first, so that nothing writes to the database:

```bash
kubectl -n lockkeep scale deployment/console deployment/gateway --replicas=0
```

In a new cluster, do steps 1 and 2 of [Start it](#3-start-it-and-open-the-setup) first. Then restore the database, and
start Lockkeep with the old folder `lockkeep-config`:

```bash
pg_restore -h postgres.example.com -U lockkeep -d lockkeep --no-owner ../lockkeep.dump
kubectl apply -k ../lockkeep-config
```

## Get back in

If a mistake locks out every admin, you can open the setup again. You need access to the cluster:

1. Restart the console with today's date in `SETUP_REOPEN`:

   ```bash
   kubectl -n lockkeep set env deployment/console SETUP_REOPEN="$(date +%F)"
   ```

   If you repair it twice on one day, write another value, such as `2027-01-31-b`.
2. Open `https://lockkeep.example.com/setup`, and enter the value of `SETUP_TOKEN` in `secrets.yaml`.
3. Go on with step 3 of [Get back in](setup.md#get-back-in). If the repair needs a new client secret, change
   `OIDC_CLIENT_SECRET` as in [Change a key](#change-a-key) first. **Sign in to finish** then appears about 10 minutes
   later, because the console still counts the old pods.

The value can stay on the console. Only a new value opens the setup again.

## When a pod doesn't start

`kubectl -n lockkeep get pods` shows one of these:

| Status | Reason |
|---|---|
| `ImagePullBackOff` | The cluster can't pull the image. For the gateway, check `newName` and `newTag`, and the login of step 3. For the console, the published image exists from the first release on |
| `CreateContainerConfigError` | A Secret or a name in it is missing. `kubectl -n lockkeep get events --field-selector type=Warning` names it |
| `CrashLoopBackOff` | The container stops. `kubectl -n lockkeep logs -l app=console` says why, or `app=gateway` for the gateway. A `SETUP_TOKEN` needs at least 16 characters |
| `Running`, `0/1`, for the console | The console can't open its database. Its log says why |
| `Running`, `0/1`, for the gateway | Right before the setup has published a version. Later, see [Recovery](../gateway/README.md#recovery) |

A pod keeps the values and the registry login that it started with. After you corrected one of them, replace the pods:

```bash
kubectl apply -k ../lockkeep-config
kubectl -n lockkeep delete pod --all
```

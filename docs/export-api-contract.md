# Export API

The console has three read-only routes that give published versions to other programs. `scripts/export-job.sh`
uses two of them to copy versions to git. The third is for the Office service, which isn't published yet.

`tests/test_internal_api.py` pins what this page describes. If you have to change one of those tests, you
break programs that others wrote.

## Authentication

Send `Authorization: Bearer <CONTROL_PLANE_EXPORT_TOKEN>`. The token can only read these routes. A request
changes nothing and isn't recorded.

Never give `CONTROL_PLANE_TOKEN` to a program that only reads. That token belongs to the gateway's supervisor,
and it can decide whether a version becomes active. Neither token works on the other's routes.

**Treat an export as internal.** It has no secrets, but it does have your hosts, group names and the IDs of
the people who made changes.

## `GET /internal/config/versions`

Returns one JSON object for each line (`application/x-ndjson`), in the order in which the versions were
published. Every line ends with a newline. No published versions means an empty body.

| Field | Type | Meaning |
|---|---|---|
| `id` | integer | The version. IDs follow the order in which drafts were made, not published |
| `state` | string | `active` or `superseded` |
| `rendered_sha` | string | The SHA-256 of the served `gateway.yaml` |
| `published_at` | string or null | When it became active, in RFC 3339. Null if a row was changed outside the console. Such rows come last |

The fields keep this order, with `id` first. A later release may add fields and states. Treat an unknown state
as published, but not active.

**Don't use `id` to remember where you stopped**, because an old draft can be published late. Remember every ID
that you copied, with its `rendered_sha`. After a restored database, an ID can come back with other content.

## `GET /internal/config/versions/{id}/export`

Returns a tar file. The same version always gives the same file names and order.

| File | Content |
|---|---|
| `gateway.yaml` | Exactly what the gateway gets |
| `version.json` | `id`, `state`, `rendered_sha`, `created_by`, `note`, `created_at` and `published_at` |
| `client-policies/` | The Claude Code settings as files, and the organization's text for `CLAUDE.md` and for Codex's `AGENTS.md`. Only if the version has a `policy` section |
| `fleet.json` | The `fleet` section. Only if the version has one |
| `site.yaml` | The organization's details, the gateway's address and the deployment ID. Only if the version has a `site` section |

`client-policies/` has neither the overrides from **Gateway lane** on Managed policy nor the settings of groups from
**Who gets what**. Both are in `gateway.yaml`, which is right if two files differ.

`site.yaml` has `format: 1` and an `organization` mapping. `gateway_url` and `deployment_id` are there only if the
version has them.

`note` is text that an admin typed. The console removes what looks like a secret from it.

## `GET /internal/config/active/fleet`

Returns the active version's `fleet` section for the Office service:

```json
{"id": 7, "sha256": "...", "fleet": {"policy": {}, "mcp": {"catalog": {}, "grants": {}}, "inference": {}}}
```

`sha256` is the hash of `gateway.yaml`. It stays the same when only `fleet.mcp`, `fleet.inference` or a key
under **Desktop through the Office service only** changes, so use `id` to see whether there is a new version.

## Status codes

| Code | Meaning | What to do |
|---|---|---|
| 200 | Success | |
| 401 | The token is wrong, or the console has none | Stop and report it |
| 404 | No such version | Stop and report it |
| 404 on `active/fleet` | `no active version` or `no fleet section` | Ask again later |
| 409 | The version isn't published, or its policy section is damaged. `detail` says which | Skip it |
| 422 | The ID isn't a number | Fix the program |
| 503 | The console can't reach its database | Try again later. It doesn't mean that there are no versions |

## Get the active version

1. Read the list and take the line with `"state": "active"`. There is at most one.
2. Export that ID.
3. Compare `rendered_sha` in `version.json` with the line. If `state` is `superseded` by now, start again.

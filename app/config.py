"""
Configuration for the Claude apps gateway admin console.

Adapted from aws-samples/sample-claude-apps-gateway-on-aws
(admin-console/app/config.py, MIT-0; see NOTICE). Differences: the AWS-side
model-catalog write path (ECS service update via boto3) is removed -- the
catalog is a section of the console's own versioned document, edited at
/config/models, so the /models page stays a READ-ONLY view of what the gateway
serves; and the admin group(s) are configurable (`ADMIN_GROUP`,
comma-separated).

All values are read from environment variables so the same container image
can be promoted across environments without a rebuild. Secrets (session
signing key) are injected by the platform (Kubernetes Secret) rather than
baked into the image.

Auth model: this console does NOT run its own OIDC client against your identity provider.
The gateway's own OAuth token endpoint only supports the device-code grant
and refresh tokens (no authorization_code grant, so a standard OIDC redirect
against the gateway is not available). Instead, the console starts a device
authorization against the gateway, shows the admin the verification link,
polls the gateway's token endpoint, and on success holds a gateway-issued
bearer token. The gateway itself checks that token's `groups` claim against
`admin.admin_groups` on every admin API call, so:
  - every admin write audits as oidc:<sub> in the gateway's own audit log
    (a successful admin READ leaves no actor)
  - this console never holds a static x-api-key admin credential
  - the gateway enforces group membership on the spend pages; the /config pages
    work on the console's own database, so there ADMIN_GROUP is the only check
"""
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="", case_sensitive=False)

    # --- Server ---
    # Must bind all interfaces inside the container -- the pod's network
    # boundary (ClusterIP/ingress) is what restricts exposure, not the app's
    # own bind address. Binding to 127.0.0.1 would break liveness probes too.
    host: str = "0.0.0.0"  # nosec B104
    port: int = 8080
    public_url: str = "http://localhost:8080"

    # --- Session (this console's own browser session, separate from the
    # gateway bearer token, which is stored inside the session) ---
    session_secret_key: str
    # 8 hours. Match it to the gateway's session.ttl_hours; the session is also
    # bounded by the token's own exp in auth.py. Until it ends, a user removed
    # from the admin group keeps the /config pages.
    session_ttl_seconds: int = 8 * 60 * 60

    # --- Claude apps gateway ---
    # The gateway's public URL. No default on purpose.
    gateway_base_url: str
    # Seconds between two sign-in polls, when the gateway's device_authorization answer has no
    # `interval`. The gateway limits the attempts itself: rate_limits.device_authorization.
    device_poll_interval_seconds: int = 5

    # --- Admin gating (the only check on /config; the gateway makes its own elsewhere) ---
    # The group(s) the console looks for in the token's `groups` claim to decide who may
    # use it. List every value of the gateway's admin.admin_groups, comma-separated, exactly
    # as your identity provider writes it in the claim: a name for most, an object ID (GUID)
    # for Entra. Not validated here: a typo fails closed at sign-in.
    # The gateway writes `groups` in its own token, whichever claim the identity provider used,
    # so nothing here follows oidc.groups_claim. A token without `groups` matches no group.
    # NOTE: with Entra's "groups assigned to the application" setting the claim carries DIRECT
    # memberships only. No default on purpose.
    admin_group: str

    @property
    def admin_groups(self) -> list[str]:
        return [g.strip() for g in self.admin_group.split(",") if g.strip()]

    # --- Display names for group IDs (optional, display-only) ---
    # A provider that puts IDs in the claim (Entra) gives IDs everywhere
    # (spend-limit scopes, effective rows), and the gateway has no API for their
    # display names. This map is JSON that you maintain, e.g.
    #   GROUP_NAMES={"00000000-...": "Example Admins"}
    # Unknown IDs render as themselves. Display data only -- NOT a
    # credential and NOT access control (the gateway enforces groups).
    # Malformed JSON in the env fails startup (pydantic raises): fail-fast
    # beats silently dropping every label.
    group_names: dict[str, str] = {}

    # --- Gateway control plane (versioned gateway.yaml + supervisor API) ---
    # Both empty = control plane disabled: /config pages render a "not configured"
    # notice and /internal/* answers 401 (no token to match), so the spend pages work
    # without a database. The token is the supervisor<->console shared bearer -- NOT a
    # gateway credential.
    control_plane_database_url: str = ""
    control_plane_token: str = ""
    # Read-only bearer for the export routes (/internal/config/versions* and
    # /internal/config/active/fleet). Presented by the export job and
    # the Office service -- the two consumers (contract
    # docs/export-api-contract.md); never by a gateway pod, never a gateway credential.
    # Its own validator on purpose: it must NOT join
    # _control_plane_pair, whose both-or-neither is the designed "control plane
    # disabled" state. Empty = the export routes answer 401.
    control_plane_export_token: str = ""

    # The folder where the console keeps pasted keys. The gateway mounts the same one at /secrets.
    # Empty = the console keeps no key and writes nothing to disk.
    secrets_dir: str = ""

    @model_validator(mode="after")
    def _control_plane_pair(self):
        if bool(self.control_plane_database_url) != bool(self.control_plane_token):
            raise ValueError(
                "CONTROL_PLANE_DATABASE_URL and CONTROL_PLANE_TOKEN must be set together"
            )
        return self

    @model_validator(mode="after")
    def _export_token(self):
        if self.control_plane_export_token:
            if not self.control_plane_database_url:
                raise ValueError(
                    "CONTROL_PLANE_EXPORT_TOKEN requires CONTROL_PLANE_DATABASE_URL"
                )
            if self.control_plane_export_token == self.control_plane_token:
                raise ValueError(
                    "CONTROL_PLANE_EXPORT_TOKEN must differ from CONTROL_PLANE_TOKEN"
                )
        return self


settings = Settings()

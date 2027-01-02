"""The document's `fleet` section: what the Office service serves at
`/cowork-bootstrap` to a Desktop that is pointed at it, and at `/bootstrap` to the M365 add-in. A
SIBLING of mcp.py (the gateway's MCP catalog), not one with it: the add-in needs a `headers`
template, which mcp.py refuses, and grants here are a UNION, there first-match.

Pure functions, no I/O. Messages land in a redirect URL, so they never show a value, and show a
key only when the name is a known one. Any other entry is named by its position.
The Office service consumes render_mcp_json()/render_policy_json(); resolve() is that service's own
algorithm, kept identical so the console can show what a device would get."""
from __future__ import annotations

import copy
import ipaddress
import json
import re
from urllib.parse import urlsplit

from app.control_plane import strict_json
from app.control_plane.mcp import tool_policy_problem
from app.control_plane.model import ConfigError, _SECRET_VALUE
from app.control_plane.validate_gateway_config import plain_url

# Group 6: the optional keys of the Desktop 19.39161.7 settings registry that no group below has.
# Gateway 2.1.303 boots with every one, and 2.1.355 serves them all at /user/bootstrap. It passes
# most of them through as they are, so _POLICY_VALUE_CHECKS checks each value here.
# Rerun scripts/desktop-parity/ at each gateway bump.
# NOT here: modelDiscoveryEnabled, isLocalDevMcpEnabled, deploymentDisplayName and
# deploymentDisplaySubtitle. The Gateway lane's desktop set owns them, and policy/validate.py
# refuses a key set in both places.
# Nor otlpContentCapture and disableEssentialTelemetry, because they decide what leaves a user's
# device. Nor any key the registry marks remotePolicy
# "remote-disabled": the gateway serves it, but Desktop takes it from MDM only. Nor
# dangerousMaxVersion: undocumented, and one bad value stops Claude opening on every device.
# The registry lists a newName for coworkVmDiskSizeGB, coworkVmIpv6Enabled and others, and already
# reads both; the vendor documents only the current names, so those are the ones used here.
# registry: w().optional()
_GROUP6_BOOL = frozenset({
    "allowManagedHooksOnly", "allowManagedPermissionRulesOnly", "allowStandardUserUpdates",
    "alwaysStartWithDefaultModel", "artifactsClaudeEnabled", "artifactsClaudeWebSearchEnabled",
    "artifactsConnectorsEnabled", "artifactsDesignEnabled", "artifactsDesignSystemsEnabled",
    "artifactsEnabled", "artifactsSlidesEnabled", "builtinBrowserEnabled",
    "claudeCodeProcessWrapperEnabled", "codeSessionRetentionIncludeSshAndWsl",
    "coworkVmIpv6Enabled", "developerModeEnabled", "disableBrowserCertificateExceptions",
    "disableDesktopLocalSessions", "disableRemotePreviewScripts", "disableSshSavedPasswords",
    "duetEnabled", "installedUpdateEnforcementEnabled", "iosSimulatorEnabled",
    "keepAwakeEnabled", "liveArtifactsEnabled", "mcpAppLocalFrameEnabled",
    "mcpAppWidgetWriteToolsEnabled", "mcpAppWidgetsEnabled", "mcpFileDownloadsEnabled",
    "mcpFileUploadsEnabled", "mcpWriteToolsAlwaysAllowEnabled", "modelCatalogEnabled",
    "projectCoordinatorEnabled", "projectsEnabled", "promptSuggestionEnabled",
    "quickEntryFileSharingEnabled", "quickEntryScreenshotsEnabled", "scheduledTasksEnabled",
    "skillScanningEnabled", "userFileUploadsEnabled", "voiceModeEnabled",
    "workAcrossAppsEnabled",
})
# registry: O([...]).optional(). codeDefaultPermissionMode also has "bypassPermissions" there;
# it is left out on purpose: every new session would start without permission prompts.
_GROUP6_ENUM = {
    "builtinBrowserDefaultDomainPolicy": ("allow", "block"),
    "codeDefaultPermissionMode": ("manual", "acceptEdits", "plan", "auto", "dontAsk"),
    "computerAccess": ("off", "scheduled-tasks"),
    "earlySessionStart": ("typing", "focus"),
    "microsoftAuthDefaultAccount": ("enabled", "disabled"),
    "releaseChannel": ("stable", "staggered"),
    "sshHostSandboxUnavailable": ("warn", "refuse"),
}
# registry: int() with gt(0)/gte(10) and lte
_GROUP6_INT = {
    "autoUpdaterIdleRestartHours": (1, 72),
    "coworkVmDiskSizeGB": (10, 100),
    "installedUpdateEnforcementHours": (1, 72),
}
_GROUP6A_KEYS = _GROUP6_BOOL | frozenset(_GROUP6_ENUM) | frozenset(_GROUP6_INT)
# The structured half; its checks are _GROUP6_STRUCTURED, below the helpers they use.
_GROUP6B_KEYS = frozenset({
    "allowedPluginMcpServers", "artifactsDesignSystemPlugins", "autoModeClassifierModel",
    "autoModeRules", "builtinBrowserAllowedDomains", "builtinBrowserBlockedDomains",
    "defaultModelEffort", "deniedPluginMcpServers", "deploymentLogo",
    "mcpScheduledTaskApprovalLifetimeDays", "modelCatalogUrl", "organizationAnnouncement",
    "quickEntryDefaultShortcut", "remoteFileDownloads", "sshConfigs", "usageTags",
    "userContentRendererUrl",
})
_GROUP6_KEYS = _GROUP6A_KEYS | _GROUP6B_KEYS

# Every key that fleet.policy may carry. None is required: a key that the document doesn't carry is
# unset on the device, which then uses Desktop's own default. The Office service
# permits this set PLUS the old attribution spelling.
# That service has its own floor for the three plugin and chooser keys; the gateway
# has none, so there an unset plugin key lets users add their own plugins.
# builtinToolPolicy: an `ask` entry prompts on every call in Code sessions, in every permission
# mode, Auto included, and it turns off the app's remembered "always allow" for that tool. On a
# FILE tool (Read, Write, Edit, Glob, Grep) in Cowork it may block instead of asking: `Edit` did
# on a device, and the vendor's reference doesn't mention it. Neither is enforcement, because the
# shell is a way around a prompt and a block. `Task` is the one worth asking for: it gates each
# subagent, not each action.
# autoUpdaterEnforcementHours: a set value restarts Desktop when the window ends, whatever the user
# is doing. Unset is 72 hours and waits until the app is idle.
PERMITTED_POLICY_KEYS = _GROUP6_KEYS | frozenset({
    "allowedPluginMarketplaces", "autoUpdaterEnforcementHours", "banner",
    "builtinToolPolicy",
    "coworkEgressAllowedHosts", "deploymentOrganizationUuid",
    "disableAutoUpdates", "disableNonessentialTelemetry",
    "endUserAttribution", "isDesktopExtensionEnabled",
    "isDesktopExtensionSignatureRequired", "otlpEndpoint", "otlpProtocol",
    "otlpResourceAttributes", "otlpTracesEnabled", "toolSearchEnabled",
}) | frozenset({
    # The Office service has a floor for these. A document value wins over it.
    "userPluginMarketplacesEnabled", "userPluginUploadsEnabled", "disableDeploymentModeChooser",
}) | frozenset({
    # desktopHome replaces ENDED_TAB_KEYS. They stay PERMITTED, because older Desktop versions
    # still read them and documents that carry them stay valid. desktopHome: standard|off;
    # unset reads as standard on current Desktop.                        Desktop >=1.52386.0
    "desktopHome", "chatTabEnabled", "chatAdvancedFileAnalysisEnabled",
}) | frozenset({
    # Group 1, security and compliance. Omitted == the vendor default.
    #   inferenceGatewayOidcAuthFlow  "broker" signs in through the OS Entra broker (WAM /
    #     Company Portal) instead of a loopback browser flow, satisfying Conditional Access
    #     policies that require a compliant/managed device. Entra-only. NO silent fallback:
    #     where the broker is unavailable (Linux, a Mac without the Enterprise SSO profile)
    #     the inference sign-in FAILS with an error naming the browser flow -- a fallback
    #     would bypass the device policy the broker was chosen for (vendor entra-broker page;
    #     only managed MCP servers and the M365 connector fall back). Older builds ignore it.
    #                                                                    Desktop >=1.25927.0
    #   updateViaUpdatesHost          true reads the update feed from releases.claude.com
    #     instead of api.anthropic.com -- the vendor's lever for networks that BLOCK that host.
    #     Where api.anthropic.com is open it only adds a host to allow. Once it is served, a
    #     rollback to a version without it moves the feed back to api.anthropic.com.
    #                                                                    Desktop >=1.26832.0
    #   disableNonessentialServices   true blocks connector favicons, artifact previews and
    #     the MCP Apps widget origin, so users lose those.                 Desktop >=1.2581.0
    #   sshHostAllowlist              hosts Code may open SSH remote sessions to; unset or []
    #     keeps the feature OFF. Beta-gated by
    #     betaFeatureKey sshRemoteSessions.                              Desktop >=1.40609.0
    "inferenceGatewayOidcAuthFlow", "updateViaUpdatesHost",
    "disableNonessentialServices", "sshHostAllowlist",
}) | frozenset({
    # Group 2, telemetry and UX.
    #   otlpAuthMode / otlpHeaders / otlpHeadersHelper  the exporter's sign-in to a collector that
    #     needs one.                                          Desktop >=1.30096.1 / 1.2581.0
    #     Two things the key names don't show (Desktop 1.40609.0 registry):
    #       * otlpHeadersHelper is one of USER_CONSENT_KEYS, which says when Desktop asks.
    #       * both header maps carry `redact: presence` -- the vendor itself treats their
    #         contents as sensitive, which is the same judgement _HEADER_DENY encodes below.
    #   otlpDesktopLogLevel           off|error|warn|info|debug; `warn` is quiet in steady state
    #     but still surfaces exporter failures.                          Desktop >=1.9255.0
    #   disableFeatureDiscovery       registry default false. Publishing false states it, so a
    #     vendor change of the default cannot remove the What's-new nudges.
    #                                                                    Desktop >=1.21459.0
    #   disableConfigDeprecationWarnings  registry default false. It hides the in-app warning
    #     about an outdated key. Fixing the key is better: the vendor always shows the final
    #     24-hour reminder. The registry gives its first version as `@next`, the changelog as
    #     1.40609.0.
    #   inferenceSessionLifetimeSec   set it to the gateway's session TTL, so the client warns
    #     before expiry instead of failing mid-task.                    Desktop >=1.14271.0
    #   inferenceMaxTokensPerWindow + inferenceTokenWindowHours  a per-user CLIENT-SIDE soft cap,
    #     explicitly NOT a server-enforced quota -- the gateway's spend limits remain the control.
    #     INERT unless BOTH are set; the policy card badges a lone half rather than refusing it
    #     (a refusal would lock both halves out of the typed card -- see inert_policy_keys).
    #     A runaway-loop tripwire, not a budget.  Desktop >=1.2581.0
    #   inferenceCustomHeaders        routing/tenant headers only, no credentials (the vendor's
    #     own words); distributed as plain configuration.               Desktop >=1.8089.0
    #   modelPrefer1mContext          through the Office service it is inert while
    #     fleet.inference.model_discovery is false (the explicit list carries prefer1m instead).
    #     Through the gateway it shows ONE picker entry per model instead of a plain and a 1M one
    #     (Desktop >=2.31226.0). On Desktop >=2.19675.0 both assume 1M for a model the
    #     app knows; an older app, or an unknown id, gets 200K on the plain entry only.
    #     Desktop >=1.28929.0
    "otlpAuthMode", "otlpHeaders", "otlpHeadersHelper", "otlpDesktopLogLevel",
    "disableFeatureDiscovery", "disableConfigDeprecationWarnings",
    "inferenceSessionLifetimeSec", "inferenceMaxTokensPerWindow",
    "inferenceTokenWindowHours", "inferenceCustomHeaders", "modelPrefer1mContext",
}) | frozenset({
    # Group 3, governance. Shapes are from the Desktop 1.40609.0 settings registry, not from prose.
    #   organizationInstructions      1-3000 chars, appended to the SYSTEM PROMPT in Chat,
    #     Cowork and Code. Over 3000 is REJECTED OUTRIGHT, not truncated -- hence a value check
    #     rather than a UI hint. groupOverride is `verbatim`: a group value REPLACES, never
    #     merges. GUIDANCE THE MODEL SEES, NOT AN ENFORCED CONTROL (the registry's own words);
    #     never describe it as a policy boundary.                        Desktop >=1.37937.0
    #   skillCreationEnabled          default ON. Off hides the creation/upload surfaces and
    #     disables the agent's skill-creation tools. A FEATURE-AVAILABILITY control, NOT a data
    #     boundary.                                                      Desktop >=1.25927.0
    #   disableBundledSkills          turns off Claude Code's bundled skills/workflows. Intended
    #     for deployments without WebFetch/WebSearch.                    Desktop >=1.15962.0
    #     Shares its NAME with the managed-settings key security.disableBundledSkills
    #     (policy/keys.py), a different channel to the same behaviour. Nothing here says which
    #     wins on a device, so set one of them.
    #   mcpToolTimeoutSec             per-tool timeout for the managed MCP servers, 60..3600
    #     SIDE EFFECT the vendor's docs state: "a command can run for up to 600 seconds, or this
    #     value if lower" -- so 120 also caps every shell command in the Claude tab at two
    #     minutes.                                                       Desktop >=1.37937.0
    #   mcpPersistentAlwaysAllowEnabled  whether an always-allow choice survives the session.
    #                                                                    Desktop >=1.24012.9
    #   claudeInChromeEnabled         the Chrome integration.            Desktop >=1.34493.0
    #   disabledBuiltinTools          argument-scoped deny list, e.g. Read with a glob. maxItems
    #     100. It may OVERLAP builtinToolPolicy: the registry documents each key's error
    #     behaviour but NOT their interaction, so nothing here refuses the pair. Both keys are
    #     served as they are.                                            Desktop >=1.2581.0
    #     Tested on a device for ONE case: builtinToolPolicy `"Read": "allow"` + scoped
    #     `Read(**/...)` entries here. In the Desktop CODE TAB the
    #     deny wins where it matches and plain reads still work; no configuration warning. The
    #     same rules do NOT bind a COWORK task (it still read the files): by the vendor's
    #     reference, a relative rule covers only a Code project folder, and a full path starts
    #     with `//`. `Read(//**/...)` in Cowork is untested. So is every other overlap (an `ask`
    #     entry, a bare name in both), so don't publish one: nobody can say which answer the
    #     device gives.
    #   allowedWorkspaceFolders       maxItems 200; unset == UNRESTRICTED. Before you publish a
    #     list: the client REWRITES bare strings into path objects, honours only a FIXED set of
    #     percent-var expansions (others are silently ignored, and ALL are ignored on an SSH
    #     host), and that transform breaks byte-equality against a device-reported config.
    #                                                                    Desktop >=1.2581.0
    #   autoModeEnabled               offers Auto mode in the permission selector, letting the
    #     model self-select which actions need approval. It doesn't replace the default policy:
    #     an `ask` entry in builtinToolPolicy still prompts. A
    #     Claude Code managed-settings permissions.disableAutoMode overrides this key.
    #                                                                    Desktop >=1.10628.0
    "organizationInstructions", "skillCreationEnabled", "disableBundledSkills",
    "mcpToolTimeoutSec", "mcpPersistentAlwaysAllowEnabled", "claudeInChromeEnabled",
    "disabledBuiltinTools", "allowedWorkspaceFolders", "autoModeEnabled",
}) | frozenset({
    # Group 4, cost visibility. The other two do nothing without inferenceModelPricingEnabled.
    # ** These are ESTIMATES FOR VISIBILITY. Never an invoice, never a spend control. The
    # gateway's own spend limits are the control. Do not describe the Usage-page number as
    # authoritative in any comment, banner or doc. **
    #   inferenceModelPricingEnabled  the estimate uses the client's own default rates, so
    #     nobody has to keep a rate table current.                       Desktop >=1.37937.0
    #   inferenceModelPricingMultiplier  capped at 1, so it can only model a DISCOUNT off list
    #     -- it cannot mark up.                                          Desktop >=1.37937.0
    #   inferenceModelPricing         your own rates; a stale row is worse than no row. A LIST of
    #     rows, each carrying `name` plus the four rates -- NOT a map keyed by model id (see
    #     _pricing_rows). Each row's `name` is one of the ids fleet.inference.models serves:
    #     BARE Claude ids, never a 1m-suffixed twin (that list refuses the suffix; 1M
    #     capability rides the supports1m flag on the same entry). gateway.models is a DIFFERENT
    #     section, edited by catalog.py -- do not take
    #     the id list from there.                                        Desktop >=1.37937.0
    "inferenceModelPricingEnabled", "inferenceModelPricingMultiplier", "inferenceModelPricing",
}) | frozenset({
    # Group 5, from the vendor's configuration reference. Which of these the gateway serves comes
    # from a boot test (scripts/lane-bootgate.sh), never from strings in the binary.
    #   isClaudeCodeForDesktopEnabled / coworkTabEnabled  surface toggles (vendor defaults true).
    #     coworkTabEnabled is one of ENDED_TAB_KEYS. desktopHome off + Code off leaves nothing
    #     (vendor reference).
    #   disableDeepLinkRegistration   stops web pages opening the app via claude://.
    #   disableBypassPermissionsMode  the DESKTOP form: removes bypass from Code sessions AND
    #     Cowork tasks. The CLI form (permissions.disableBypassPermissionsMode:
    #     disable) covers Code sessions only. The gateway serves it from 2.1.281.
    #                                                                    Desktop >=1.46388.1
    #   blockReadsOutsideWorkingDirectories  Code sessions; the block takes effect only in
    #     sessions running Claude Code >=2.1.257 (vendor code.md).
    #                                                                    Desktop >=1.46388.1
    #   skipWebFetchPreflight         Code-session WebFetch stops asking api.anthropic.com per
    #     domain (and stops sending every fetched hostname there). Useful where
    #     api.anthropic.com is blocked.                                  Desktop >=1.37937.0
    #   sshClientPath / sshTransport  beta SSH-session engine keys.
    #   microsoftAuthBroker           registry enum auto|disabled|required;
    #     `required` only from 1.49585.0 -- earlier versions read it as `disabled`
    #     and fall back to browser sign-in, the OPPOSITE posture (vendor connectors-m365.md).
    #     The gateway takes `required` from 2.1.281; 2.1.272 refuses to boot with it.
    #   claudeAiImport                {enabled, automatic3pImport, exportEnabled, bannerBehavior,
    #     allowedOrganizationUuids};
    #     a NEW inbound data path (claude.ai history onto the device), so decide before you
    #     publish it.
    #   relaunchEnforcementHours / configRecheckIntervalMinutes  how soon a change reaches a
    #     device: 0-336 h (0 = at once) and 2-30 min. Read from the NEWEST served response,
    #     no restart needed for a change to these two.                  Desktop >=1.46388.1
    #   chat/cowork/codeSessionRetentionDays 1-3650  how long idle sessions stay on the device.
    #     sessionRetentionHold kept them longer. fleet_warnings says why it no longer does.
    #   inferenceStreamIdleTimeoutSec 300-1800; only helps if the gateway or its upstream writes
    #     SSE keep-alive pings during silence, which is untested here.
    "isClaudeCodeForDesktopEnabled", "coworkTabEnabled", "disableDeepLinkRegistration",
    "disableBypassPermissionsMode", "blockReadsOutsideWorkingDirectories",
    "skipWebFetchPreflight", "sshClientPath", "sshTransport", "microsoftAuthBroker",
    "claudeAiImport", "relaunchEnforcementHours", "configRecheckIntervalMinutes",
    "chatSessionRetentionDays", "coworkSessionRetentionDays", "codeSessionRetentionDays",
    "sessionRetentionHold", "inferenceStreamIdleTimeoutSec",
})

# ---- where a policy key actually reaches ------------------------------------------------
# fleet.policy feeds TWO bootstrap servers. The Office service serves every permitted key at
# /cowork-bootstrap; the gateway serves a SUBSET in gateway.yaml's desktop: block at
# /user/bootstrap, which is what a Desktop pointed at the gateway reads.
#
# Established by booting the real binary with a LIVE Postgres (without one the test cannot catch
# these -- the binary validates the managed block after connecting to its store):
# scripts/lane-bootgate.sh. Repeat it on EVERY binary bump, because releases accept more keys:
# of the ones tested, 2.1.272 and 2.1.303 each took keys that the one before refused.
# Every permitted key is classified (tests pin that PROPERTY, never a count). The guard in
# _validate_policy therefore fires only for a key ADDED to PERMITTED_POLICY_KEYS without a boot
# test.
# One run reports every offending key of ONE refusal class, but the classes are STAGED: an
# earlier class hides a later one (2.1.272's otlp* refusals hid claudeInChromeEnabled's). Always
# finish with a residual boot that LISTENS.
GATEWAY_DESKTOP_ACCEPTED = _GROUP6_KEYS | frozenset({
    "allowedPluginMarketplaces", "allowedWorkspaceFolders", "autoModeEnabled",
    "autoUpdaterEnforcementHours", "banner", "builtinToolPolicy",
    "chatAdvancedFileAnalysisEnabled", "chatTabEnabled", "coworkEgressAllowedHosts",
    "deploymentOrganizationUuid", "desktopHome", "disableAutoUpdates", "disableBundledSkills",
    "disableDeploymentModeChooser", "disableFeatureDiscovery", "disableNonessentialServices",
    "disableNonessentialTelemetry", "disabledBuiltinTools", "endUserAttribution",
    "inferenceMaxTokensPerWindow", "inferenceTokenWindowHours", "isDesktopExtensionEnabled",
    "isDesktopExtensionSignatureRequired", "mcpPersistentAlwaysAllowEnabled",
    "modelPrefer1mContext", "otlpDesktopLogLevel", "otlpTracesEnabled", "skillCreationEnabled",
    "toolSearchEnabled", "updateViaUpdatesHost",
    # 2.1.252 refuses each as `unknown desktop key`, and 2.1.272 takes them (the vendor's docs
    # say 2.1.260 for the two userPlugin keys). project_desktop puts any of them that
    # fleet.policy sets into the next render, so an older replica fails the canary.
    "disableConfigDeprecationWarnings", "inferenceModelPricing", "inferenceModelPricingEnabled",
    "inferenceModelPricingMultiplier", "mcpToolTimeoutSec", "organizationInstructions",
    "sshHostAllowlist", "userPluginMarketplacesEnabled", "userPluginUploadsEnabled",
    # 2.1.252 refuses skipWebFetchPreflight and relaunchEnforcementHours (which needs 2.1.260,
    # says the vendor), and 2.1.272 takes them. The other five also boot on 2.1.252.
    "claudeAiImport", "coworkTabEnabled", "disableDeepLinkRegistration",
    "isClaudeCodeForDesktopEnabled", "microsoftAuthBroker", "relaunchEnforcementHours",
    "skipWebFetchPreflight",
    # 2.1.272 refuses each one at boot, and 2.1.303 takes them. The vendor's docs say 2.1.293
    # for sshTransport and 2.1.281 for the others that they list, which leave out the three
    # retention periods and the hold.
    "blockReadsOutsideWorkingDirectories", "chatSessionRetentionDays",
    "codeSessionRetentionDays", "configRecheckIntervalMinutes", "coworkSessionRetentionDays",
    "disableBypassPermissionsMode", "sessionRetentionHold", "sshClientPath", "sshTransport",
})
# key -> the gateway's own refusal text, quoted. Prose because the REASON decides the remedy:
# "set by the gateway" means configure it gateway-side (telemetry.forward_to for the otlp keys,
# upstreams:/models: for the inference ones) and NOTHING is lost there; "Anthropic-hosted
# control plane" means the key is honored only when Anthropic's own control plane delivers it, so
# this gateway does not carry it. A third class, "unknown desktop key", means THIS binary cannot
# carry the key yet; on 2.1.303 no permitted key is left in it.
_GW = "set by the gateway from its own configuration - configure upstreams:/models: instead"
_OTLP = "set by the gateway - it relays OTLP itself; configure telemetry.forward_to instead"
_HOSTED = ('Bootstrap intake dropped "claudeInChromeEnabled": only honored when delivered by the '
           "Anthropic-hosted control plane")
GATEWAY_DESKTOP_REFUSED = {
    "claudeInChromeEnabled": _HOSTED,
    # The gateway REFUSES the old spelling and names it, even though the Office service still
    # accepts it. `project_desktop` canonicalizes before filtering, so a document that stores
    # the old name still SERVES endUserAttribution here; this entry is what makes the
    # /config/fleet badge tell the truth about the raw key.
    # Deliberately NOT in PERMITTED_POLICY_KEYS: that set holds canonical names only,
    # because _validate_policy canonicalizes first.
    "enduserAttribution": "deprecated name for endUserAttribution - use endUserAttribution",
    "inferenceCustomHeaders": _GW,
    "inferenceGatewayOidcAuthFlow": _GW,
    "inferenceSessionLifetimeSec": _GW,
    # 2.1.272 says `unknown desktop key`; 2.1.303 names it gateway-set.
    "inferenceStreamIdleTimeoutSec": _GW,
    # 2.1.252 refuses these two as `unknown desktop key`; 2.1.272 names the reason.
    "otlpAuthMode": _OTLP,
    "otlpEndpoint": _OTLP,
    "otlpHeaders": _OTLP,
    "otlpHeadersHelper": _OTLP,
    "otlpProtocol": _OTLP,
    "otlpResourceAttributes": _OTLP,
}


def project_desktop(policy: dict) -> dict:
    """fleet.policy -> the keys the gateway's desktop: block accepts. A refused key is OMITTED,
    not rewritten: omission leaves the device on its own default, which is the safe
    direction. Untested keys cannot be present -- _validate_policy refuses them at save.

    Canonicalizes through POLICY_KEY_ALIASES first, exactly as _validate_policy does. The two must
    agree: validate accepts a document on its CANONICAL keys, so filtering raw ones here would drop
    a key validate had just approved -- and for the one alias that exists, attribution, dropping it
    means attribution OFF on every managed Desktop device."""
    out = {}
    for key, value in policy.items():
        canonical = POLICY_KEY_ALIASES.get(key, key)
        if canonical in GATEWAY_DESKTOP_ACCEPTED:
            out[canonical] = value
    return out


def lane_reach(key: str) -> str:
    """'both', or the gateway's refusal reason. Used by the /config/fleet badge.

    The third branch is DEFENSIVE, not expected: _validate_policy refuses an untested key at
    save, so no stored policy should carry one. It exists for a row edited by hand in the
    database -- a badge is a better outcome there than a KeyError."""
    if key in GATEWAY_DESKTOP_ACCEPTED:
        return "both"
    return GATEWAY_DESKTOP_REFUSED.get(key, "not yet tested with the gateway")


# Vendor rename (Desktop 1.25927.0): `enduserAttribution` -> `endUserAttribution`. The old
# spelling is accepted until 2026-10-07 12:00 PT and then READS
# FALSE (fail-closed: no identity shown, no enduser.id emitted). The two spellings are ONE slot:
# either is valid, both at once is refused, and
# the typed save path canonicalizes to the new name, so saving the attribution card once renames
# it.
# The alias keeps stored versions with the old spelling editable and rollable. Delete it when no
# version you could roll back to carries that spelling.
POLICY_KEY_ALIASES = {"enduserAttribution": "endUserAttribution"}


def _positive_int(v) -> bool:
    """A positive whole number, and NOT a bool. `bool` is a subclass of `int` in Python, so a
    bare isinstance(v, int) accepts True as 1 -- which would let `inferenceTokenWindowHours:
    true` validate as a one-hour window and reach every device."""
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def _int_between(lo: int, hi: int):
    """A non-bool int in [lo, hi]. Not _positive_int because 0 is legal where lo is 0
    (relaunchEnforcementHours: 0 = restart required at once, vendor bootstrap page)."""
    return lambda v: isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _one_of(*values: str):
    """Membership that also takes an unhashable JSON value without raising."""
    return lambda v: isinstance(v, str) and v in values


# The one boolean row, shared by every boolean key (a plain tuple, so sharing is safe).
_BOOL = (lambda v: isinstance(v, bool),
         "must be true or false")
_IMPORT_KEYS = {"enabled", "automatic3pImport", "exportEnabled", "bannerBehavior",
                "allowedOrganizationUuids"}
_UUID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _uuids(v) -> bool:
    """The gateway refuses the whole config for one entry that isn't a UUID with its dashes."""
    return isinstance(v, list) and all(isinstance(i, str) and _UUID.fullmatch(i) for i in v)


def _claude_ai_import(v) -> bool:
    """claudeAiImport is ONE object key (vendor import page): three booleans, a
    bannerBehavior enum and a list of organization UUIDs, every field optional, the vendor
    default for each boolean false. A null list is refused: the gateway drops it, which would
    leave the import open to every organization.
    NARROWER THAN THE REGISTRY ON PURPOSE: Desktop 1.52386.0 also carries url / oauthIssuer /
    oauthClientId (undocumented, user-consent-gated, all three together = a remote pull of
    claude.ai history onto the device). An undocumented inbound OAuth path is refused; so is
    `{}`, a no-op value."""
    return (isinstance(v, dict) and bool(v) and set(v) <= _IMPORT_KEYS
            and all(isinstance(v[k], bool)
                    for k in v.keys() - {"bannerBehavior", "allowedOrganizationUuids"})
            and _uuids(v.get("allowedOrganizationUuids", []))
            and v.get("bannerBehavior", "off") in ("off", "detect", "show"))


_BANNER_KEYS = {"enabled", "text", "backgroundColor", "textColor", "linkUrl"}


def _banner(v) -> bool:
    """The banner object. Registry (Desktop 1.52386.0): enabled boolean, and
    text / backgroundColor / textColor / linkUrl each a plain optional STRING. "Maximum 200
    characters" (truncated on overflow), "six-digit hex" and "HTTPS URL" are the registry's
    DESCRIPTIONS, not constraints -- enforcing them would make the console narrower than the
    vendor on a key that every save re-validates, so only the types are checked."""
    return (isinstance(v, dict) and set(v) <= _BANNER_KEYS
            and isinstance(v.get("enabled", False), bool)
            and all(isinstance(v[k], str) for k in _BANNER_KEYS - {"enabled"} if k in v))


def _tool_policy_values(v) -> bool:
    """builtinToolPolicy: tool name or argument-scoped rule -> allow|ask. The vendor accepted
    `ask-session` only until 2026-10-07 and reads it as `ask` since; refuse it so no
    document carries a value that means something else. `blocked` is NOT a builtinToolPolicy value
    (that is disabledBuiltinTools); it is a managedMcpServers toolPolicy value, a different key."""
    return (isinstance(v, dict) and bool(v)
            and all(isinstance(k, str) and bool(k.strip()) and val in ("allow", "ask")
                    for k, val in v.items()))


# Header-map guard. The vendor distributes these maps as PLAIN CONFIGURATION -- its own words for
# inferenceCustomHeaders are "routing/tenant headers only, no credentials" -- and a fleet document
# is not a secret store (documents never contain secrets; see _credential_paths below).
# This checks the header NAME. model._SECRET_VALUE checks the VALUE and catches Bearer/sk-/JWT/
# ghp_/AKIA/url-userinfo shapes anywhere in the section, but it would pass an OPAQUE token such as
# "a7f3c091" under an Authorization key -- which is precisely the mistake a header map invites.
# The two guards are complementary; neither covers the other's case, and both are tested.
# Only the `key` alternative is word-boundaried; the other seven are DELIBERATE substring
# matches, so `X-Tokenizer`, `X-Cookies`, `X-Secretariat`, `X-Passwordless` and `X-Api-Keystone`
# are all refused too. That asymmetry is intentional: `key` is the one short English word that
# appears inside innocent header names (`X-Keystone`, `X-Monkey`), and a guard with false
# positives is one people learn to route around. Do not "fix" the other seven by adding
# boundaries -- `X-Auth-Token-V2` must stay refused.
# `auth` rather than `authorization`: it strictly subsumes the longer form
# and additionally refuses a bare `X-Auth`, which would slip past BOTH guards.
# It also refuses `WWW-Authenticate`, which is a RESPONSE header and never an outbound routing
# header, so the false positive costs nothing real.
# TWO RESIDUALS, accepted on purpose:
#   * `session` is NOT in the list -- `X-Session-Id` is a legitimate tenant-routing header, and
#     refusing it is the false positive this guard is shaped to avoid.
#   * camelCase `X-SessionKey` / `X-PrimaryKey` are NOT refused: `\b` sees no boundary between
#     two letters, and a case-aware lookbehind would start refusing `X-Monkey` again.
# Both residuals rest on the same footing as the guard's stated limit -- the vendor documents
# these maps as routing-only, and model._SECRET_VALUE still catches credential-SHAPED values.
_HEADER_DENY = re.compile(
    r"auth|token|secret|cookie|password|credential|api[-_]?key|\bkey\b", re.I)


def _plain_headers(v) -> bool:
    return isinstance(v, dict) and all(
        isinstance(name, str) and isinstance(value, str) and not _HEADER_DENY.search(name)
        for name, value in v.items())


# One shared row object for both header maps -- the table's values are plain tuples, so sharing
# one is safe and keeps the two rows from drifting apart.
_HEADERS_CHECK = (_plain_headers,
                  "must be a mapping of routing header names to plain string values -- "
                  "no authorization/token/key/secret/cookie/password header names "
                  "(credentials never go in a config document)")


def _str_list(v) -> bool:
    """A list of non-empty strings. Shared by every list-shaped policy key so the element rule
    lives in ONE place -- sshHostAllowlist has no documented cap and uses it directly."""
    return isinstance(v, list) and all(isinstance(s, str) and s.strip() for s in v)


_FOLDER_KEYS = {"path", "mode", "isDefaultSelected"}


def _folder_entry(e) -> bool:
    """One allowedWorkspaceFolders entry. The registry is a UNION -- Fn([D().min(1), <path
    object>]) -- with a .transform that rewrites a bare string into {path: ...}. Accepting only
    the string half would refuse a form the vendor accepts, and would refuse a device-reported
    list pasted straight back in (the client reports the TRANSFORMED objects). The object form
    carries two optional fields (Desktop 1.52386.6 registry: `mode` enum ["rw","ro"],
    `isDefaultSelected` boolean optional):
    `mode` ro = viewable/searchable, not modifiable in Cowork; file tools only in Code;
    `isDefaultSelected` = pre-selected on the new-task page, trust prompt skipped."""
    if isinstance(e, str):
        return bool(e.strip())
    return (isinstance(e, dict) and "path" in e and set(e) <= _FOLDER_KEYS
            and isinstance(e["path"], str) and bool(e["path"].strip())
            and e.get("mode", "rw") in ("rw", "ro")
            and isinstance(e.get("isDefaultSelected", False), bool))


def _bounded_str_list(v, cap: int) -> bool:
    """_str_list plus the registry's maxItems. NOTE the registry gives the cap but does NOT say
    whether an over-cap array is rejected or truncated on the device, so serving one has no known
    outcome. That is why it is refused."""
    return _str_list(v) and len(v) <= cap


# inferenceModelPricing is a LIST OF ROWS, each carrying `name` plus all four rate fields --
# NOT a map keyed by model id. From the Desktop 1.40609.0 registry: the term is
# `A(j({name: ..., inputPerMtok: Hs(), outputPerMtok: Hs(), cacheReadPerMtok: Hs(),
# cacheWritePerMtok: Hs()}))` (`A(` is the array builder -- cross-checked against
# disabledBuiltinTools, whose term is `A(D())`), and the key's own long description gives the
# flat form as `"inferenceModelPricing": [{"name": "claude-sonnet-4-6", "inputPerMtok": 2.4,
# ...}]`.
# "all four required" is the registry's own wording. What a device does with a PARTIAL row is
# unknown -- it is refused because the shape is wrong.
# cacheWritePerMtok prices 5-minute and 1-hour writes alike; there is no separate field.
PRICING_RATE_FIELDS = frozenset({"inputPerMtok", "outputPerMtok",
                                 "cacheReadPerMtok", "cacheWritePerMtok"})
PRICING_ROW_FIELDS = PRICING_RATE_FIELDS | {"name"}


def _rate(v) -> bool:
    """One USD-per-million-tokens rate. registry: `O().min(0).max(1e4)` -- so 0..10000, and the
    CEILING is the vendor's, not ours. Zero is legal (a genuinely free model is not an error).
    bool is a subclass of int, so True would otherwise price a model at 1.0."""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 10_000


def _pricing_rows(v) -> bool:
    return isinstance(v, list) and all(
        isinstance(row, dict) and set(row) == PRICING_ROW_FIELDS
        and isinstance(row["name"], str) and row["name"].strip()
        and all(_rate(row[f]) for f in PRICING_RATE_FIELDS)
        for row in v)


# ---- group 6b: structured shapes, from the Desktop 19.39161.7 registry ----
def _js_len(v: str) -> int:
    """String length as Desktop counts it: UTF-16 units, so an emoji is two."""
    return len(v.encode("utf-16-le", "surrogatepass")) // 2


def _text(v, cap: int | None = None) -> bool:
    return isinstance(v, str) and bool(v.strip()) and (cap is None or _js_len(v.strip()) <= cap)


def _matches(pattern: str):
    return lambda v: isinstance(v, str) and re.fullmatch(pattern, v) is not None


def _rows(v, cap: int, ok) -> bool:
    return isinstance(v, list) and len(v) <= cap and all(isinstance(e, dict) and ok(e) for e in v)


def _plugin_mcp_servers(v) -> bool:
    """Claude Code compares a pattern with the server's full address, so one with no scheme
    matches nothing: a block entry that blocks nothing."""
    return _rows(v, 100, lambda e: set(e) == {"serverUrl"} and _text(e["serverUrl"])
                 and re.match(r"\*$|\*://|(https?|wss?):", e["serverUrl"].strip(),
                              re.I | re.A))


def _hosts(v, dead_entry: str | None = None) -> bool:
    """Desktop's host format (`*`, localhost, host[:port], *.host[:port]; a host needs a dot).
    Anything else matches nothing. `dead_entry` is a form that has no effect in this list."""
    def ok(e: str) -> bool:
        m = re.fullmatch(r"(\*|(?-i:localhost)|(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)+)"
                         r"(?::([1-9][0-9]{0,4}))?", e, re.I | re.A)
        return (m is not None and int(m[2] or 1) <= 65535 and not (m[1] == "*" and m[2])
                and m[1].lower() != dead_entry)
    return _str_list(v) and len(v) <= 500 and all(ok(e) for e in v)


# Desktop's accelerator names, and its rule for this key.
_MODIFIERS = {"Command", "Cmd", "Control", "Ctrl", "CommandOrControl", "CmdOrCtrl", "Super",
              "Meta", "Alt", "Option", "AltGr", "Shift"}
_SHORTCUT_KEY = re.compile(
    r"[A-Za-z0-9]|F([1-9]|1[0-9]|2[0-4])|num([0-9]|dec|add|sub|mult|div)"
    r"|[)!@#$%^&*(:;=<,_\->.?/~`{}\]|\[\\'\"]"
    r"|Plus|Space|Tab|Numlock|Scrolllock|Backspace|Delete|Return|Enter|Up|Down|Left|Right|Home"
    r"|End|PageUp|PageDown|Escape|Esc|VolumeUp|VolumeDown|VolumeMute|MediaNextTrack"
    r"|MediaPreviousTrack|MediaStop|MediaPlayPause|PrintScreen")


def _shortcut(v) -> bool:
    if v in ("off", "double-tap-option", "Alt+Space", "Option+Space"):
        return True
    if not isinstance(v, str):
        return False
    parts = v.split("+")
    keys = [p for p in parts if p not in _MODIFIERS]
    second = [p for p in parts if p in ("Alt", "Option", "AltGr", "Shift")]
    return (len(keys) == 1 and keys[0] != "F5" and _SHORTCUT_KEY.fullmatch(keys[0]) is not None
            and bool(second) and len(parts) > len(second) + 1)


# Desktop ignores these ids for the check (vendor text), so the choice would silently not apply.
_CLASSIFIER_IGNORED = {"claude-opus-5", "claude-sonnet-5-5", "claude-opus-5-5"}


def _classifier_model(v) -> bool:
    return _text(v) and v.strip().removesuffix("[1m]") not in _CLASSIFIER_IGNORED


def _https_url(v, origin_only: bool = False) -> bool:
    """An https URL Desktop will take from a bootstrap: it drops loopback hosts, which for it
    means localhost, *.localhost, 127/8, 0/8, ::1 and :: (registry `rejectLoopback`)."""
    if not isinstance(v, str) or not v.startswith("https://"):
        return False
    try:
        u = urlsplit(v)
        host = (u.hostname or "").rstrip(".")
        u.port                                  # raises on a bad port
    except ValueError:
        return False
    # isascii: urlsplit's lower() turns the Kelvin sign into a k.
    if ({"@", "%"} & set(u.netloc) or not u.netloc.isascii()
            or (origin_only and v != f"https://{u.netloc}")):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # A last label that is a number makes the whole host IPv4 to a browser (127.1, 0x7f.1,
        # 2130706433). Only the plain dotted form, parsed above, is taken.
        return (re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*", host) is not None
                and re.search(r"(^|\.)(\d+|0x[0-9a-f]*)$", host) is None
                and host != "localhost" and not host.endswith(".localhost"))
    if ip.version == 6 and int(ip) < 2 ** 32:          # ::a:b, an embedded IPv4 like ::ffff:a:b
        ip = ipaddress.IPv4Address(int(ip))
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not (ip.is_loopback or ip.is_unspecified
                or (ip.version == 4 and ip.packed[0] == 0))


def _announcement(v) -> bool:
    return (isinstance(v, dict) and {"title", "body"} <= set(v)
            and set(v) <= {"title", "body", "placement", "id"}
            and _text(v["title"], 80) and _text(v["body"], 1000)
            and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", v["title"] + v["body"])
            and v.get("placement", "inline") in ("inline", "modal")
            and _text(v.get("id", "x"), 256))


def _ssh_config(e: dict) -> bool:
    return ({"id", "name", "sshHost"} <= set(e)
            and set(e) <= {"id", "name", "sshHost", "sshPort", "sshIdentityFile"}
            and all(_text(e[k]) for k in ("id", "name", "sshHost"))
            and _int_between(1, 65535)(e.get("sshPort", 22))
            and _text(e.get("sshIdentityFile", "x"))
            # Desktop drops the whole row for a network path
            and not e.get("sshIdentityFile", "").strip().replace("\\", "/").startswith(
                ("//", "/??/")))


def _usage_tag(e: dict) -> bool:
    values = e.get("values", [])
    return (set(e) <= {"name", "values", "required", "chatsAndSessions", "header"}
            and _matches(r"[A-Za-z0-9_.-]{1,64}")(e.get("name"))
            and _bounded_str_list(values, 1000) and all(_text(x, 80) for x in values)
            and isinstance(e.get("required", False), bool)
            and e.get("chatsAndSessions", "off") in ("off", "optional", "required")
            and _matches(r"[A-Za-z0-9_-]{1,64}")(e.get("header", "x")))


_AUTO_MODE_LISTS = {"allow", "soft_deny", "hard_deny", "environment"}


def _auto_mode_rules(v) -> bool:
    """Exactly the registry's members: the vendor turns Auto mode off on a device whose value is
    malformed, an unknown member included. Length is JSON.stringify's, in UTF-16 units."""
    if not (isinstance(v, dict) and set(v) <= _AUTO_MODE_LISTS | {"classifyAllShell"}
            and isinstance(v.get("classifyAllShell", False), bool)
            and all(isinstance(v[k], list) and all(isinstance(x, str) for x in v[k])
                    for k in _AUTO_MODE_LISTS & set(v))):
        return False
    text = json.dumps(v, separators=(",", ":"), ensure_ascii=False)
    return _js_len(text) <= 16384


_PLUGIN_SERVERS = (_plugin_mcp_servers,
                   'must be a list of at most 100 {"serverUrl": "<pattern>"} objects. Start each '
                   "pattern with a scheme, such as https:// or *://, or it matches nothing")
_HOST_FORM = ("must be a list of at most 500 sites such as example.com or *.example.com, with no "
              "https:// and no path, or an entry matches nothing. ")
_GROUP6_STRUCTURED = {
    "allowedPluginMcpServers": _PLUGIN_SERVERS,
    "deniedPluginMcpServers": _PLUGIN_SERVERS,
    "builtinBrowserAllowedDomains": (
        lambda v: _hosts(v, "*"),
        _HOST_FORM + 'To allow every site, set builtinBrowserDefaultDomainPolicy to "allow", '
        'not "*"'),
    "builtinBrowserBlockedDomains": (
        lambda v: _hosts(v, "localhost"),
        _HOST_FORM + "Desktop never blocks localhost"),
    "defaultModelEffort": (_one_of("low", "medium", "high", "xhigh", "max"),
                           'must be "low", "medium", "high", "xhigh" or "max"'),
    "mcpScheduledTaskApprovalLifetimeDays": (
        _int_between(0, 3650), "must be a whole number of days 0-3650 "
        "(0 = never reuse an approval; unset = no limit)"),
    "modelCatalogUrl": (_https_url, "must be an https:// URL, and not loopback"),
    "userContentRendererUrl": (lambda v: _https_url(v, origin_only=True),
                               "must be https://<host> with no path, and not loopback"),
    "artifactsDesignSystemPlugins": (
        lambda v: _str_list(v) and all(re.fullmatch(r"[^@\s]+@[^@\s]+", x) for x in v),
        "must be a list of plugin@marketplace names"),
    "autoModeClassifierModel": (
        _classifier_model,
        "must be a model id. Desktop ignores Opus 5, Sonnet 5.5 and Opus 5.5 here"),
    "autoModeRules": (
        _auto_mode_rules,
        "must be an object of allow, soft_deny, hard_deny and environment (lists of text) and "
        "classifyAllShell (true or false), at most 16384 characters. Start each list with "
        '"$defaults" to keep the built-in rules. A malformed value turns Auto mode off on every '
        "device"),
    "deploymentLogo": (
        lambda v: _matches(r"data:image/png;base64,[A-Za-z0-9+/]+={0,2}")(v)
        and len(v) <= 32768,
        'must be a PNG as "data:image/png;base64,..." of at most 32768 characters'),
    "organizationAnnouncement": (
        _announcement, "must be an object with title (1-80 characters, an emoji counts as two) "
        "and body (1-1000), no invisible control characters, and "
        'optionally placement "inline"|"modal" and id (1-256)'),
    "quickEntryDefaultShortcut": (
        _shortcut,
        'must be "off", "double-tap-option" (macOS), or Ctrl, Cmd or Super with Alt or Shift plus '
        "one key other than Insert, Capslock or F5, such as Ctrl+Alt+K. Names are case-sensitive"),
    "remoteFileDownloads": (_one_of("all", "limited", "none"),
                            'must be "all", "limited" or "none"'),
    "sshConfigs": (lambda v: _rows(v, 100, _ssh_config),
                   "must be a list of at most 100 objects with id, name and sshHost, and "
                   "optionally sshPort (1-65535) and sshIdentityFile"),
    # Desktop keeps only the last of two rows with one name
    "usageTags": (lambda v: _rows(v, 16, _usage_tag) and len({e["name"] for e in v}) == len(v),
                  "must be a list of at most 16 objects, each with its own name (letters, digits, "
                  "_ . -, up "
                  "to 64), and optionally values (up to 1000, 80 characters each), required, "
                  'chatsAndSessions "off"|"optional"|"required" and header'),
}


# Per-key VALUE checks, for keys where a wrong value reaches every device and the failure is not
# obvious from the page: `"false"` in quotes is valid JSON and would be served as it is. They
# refuse shapes, never your choice of value.
# Each row is (predicate, requirement) and cites the registry shape it enforces.
# NOTE these run when a draft is SAVED only -- publish and rollback
# re-check only the rendered gateway.yaml.
_POLICY_VALUE_CHECKS = {
    "isLocalDevMcpEnabled": _BOOL,          # only in a lane's Desktop rows and in a group's row
    "inferenceGatewayOidcAuthFlow": (
        lambda v: v in ("browser", "broker"), 'must be "browser" or "broker"'),
    "updateViaUpdatesHost": _BOOL,
    "disableNonessentialServices": _BOOL,
    "sshHostAllowlist": (
        _str_list,
        "must be a list of non-empty host patterns ([] keeps SSH off)"),
    # --- group 2, telemetry and UX ---
    # Shapes are from the Desktop 1.40609.0 settings registry
    # (`/Applications/Claude.app/Contents/Resources/app.asar`). These checks run before a draft is
    # stored, so an enum narrower than the vendor's would make a legitimate value unpublishable.
    # The registry literal is quoted at each row. NOTE the three otlp* keys here carry
    # `gatewayServable: false`, which is NOT a bootstrap blocker: otlpEndpoint, otlpProtocol and
    # otlpResourceAttributes carry the same flag, and the Office service serves them. Do not read
    # it as "cannot be served".
    "otlpAuthMode": (
        # registry: zn([`none`,`inference-credential`]).optional(), default displayOnly `none`
        lambda v: v in ("none", "inference-credential"),
        'must be "none" or "inference-credential"'),
    "otlpDesktopLogLevel": (
        # registry: zn([`off`,`error`,`warn`,`info`,`debug`]).optional(), default `error`
        lambda v: v in ("off", "error", "warn", "info", "debug"),
        'must be one of "off", "error", "warn", "info", "debug"'),
    "otlpHeadersHelper": (
        lambda v: isinstance(v, str) and bool(v.strip()),
        "must be a non-empty path to a helper that emits headers"),
    "disableFeatureDiscovery": _BOOL,
    "disableConfigDeprecationWarnings": _BOOL,
    "modelPrefer1mContext": _BOOL,
    "inferenceSessionLifetimeSec": (
        # registry: int().positive().optional() -- 0 is refused by the vendor too, not just here
        _positive_int, "must be a positive whole number of seconds"),
    "inferenceMaxTokensPerWindow": (
        # registry: int().positive().optional(), placeholder 5000000
        _positive_int, "must be a positive whole number of tokens"),
    "inferenceTokenWindowHours": (
        # registry: int().positive().lte(720).optional(), placeholder 24 -- the 720 ceiling is
        # the VENDOR's, not ours. Its own description: "Requires inferenceTokenWindowHours to
        # also be set -- without a window length the cap is inert and no limit is enforced."
        # `inert` is the vendor's word; inert_policy_keys badges exactly that condition.
        lambda v: _positive_int(v) and v <= 720,
        "must be a positive whole number of hours, at most 720"),
    "otlpHeaders": _HEADERS_CHECK,
    "inferenceCustomHeaders": _HEADERS_CHECK,
    # --- group 3, governance ---
    # Bounds from the Desktop 1.40609.0 registry; the literal is quoted at each row.
    "organizationInstructions": (
        # registry literal: D().trim().min(1).max(3e3).optional() -- `.trim()` comes FIRST, so
        # the device trims and THEN bounds. That is why this checks len(v.strip()), and why
        # bounding raw len(v) would be WRONG: "x"*3000 + "   " trims to exactly 3000 and the
        # device accepts it, so refusing it here would make the console stricter than the vendor
        # and a legitimate value unpublishable.
        # Over 3000 AFTER trimming is REJECTED OUTRIGHT, not truncated.
        # Known asymmetry, deliberate: we store and serve the UNTRIMMED string, so the served
        # bytes can differ from the value the device actually uses. Harmless -- the device trims
        # to the same thing -- but do not expect byte-equality against a device-reported config.
        # groupOverride is `verbatim`: a group value REPLACES, never merges.
        # TRAP: this is free prose, and validate_fleet scans the whole section for secrets with
        # _credential_paths. So an instruction that NAMES a credential shape is refused --
        # "Never paste a Bearer token into chat." trips _SECRET_VALUE's `Bearer\s+\S` and comes
        # back as "looks like a credential". Write the guidance without the literal shapes
        # ("Do not paste secrets, credentials, or customer PII" passes).
        lambda v: isinstance(v, str) and 1 <= len(v.strip()) <= 3000,
        "must be 1-3000 characters of text (the vendor REJECTS a longer value outright "
        "rather than truncating it); it is guidance the model sees, not an enforced control"),
    "mcpToolTimeoutSec": (
        # registry: int().min(60).max(3600).
        # What _positive_int buys HERE is TYPE exclusion, not the bool exclusion its docstring
        # leads with: `"120"` and `120.5` must not reach the range compare (a str/int compare
        # would raise TypeError). True/False happen to be outside 60..3600 anyway, so the bool
        # exclusion is not load-bearing for this key -- do not "simplify" by dropping
        # _positive_int and keeping only the range check, because the str/float cases would then
        # crash rather than refuse. Both the telemetry and governance groups route their int
        # bounds through this ONE helper on purpose: two inlined copies of "a positive int that
        # is not a bool" could drift apart. Keep it shared.
        lambda v: _positive_int(v) and 60 <= v <= 3600,
        "must be a whole number of seconds between 60 and 3600"),
    # The booleans carry a type check too: the card's value box is free text run
    # through json.loads, so `"false"` (quoted, as an admin would type for a string-valued key)
    # is valid JSON, and without the check it would be stored and served as it is. The device then
    # gets a truthy non-empty string where it expects a boolean.
    "autoModeEnabled": _BOOL,
    "skillCreationEnabled": _BOOL,
    "disableBundledSkills": _BOOL,
    "mcpPersistentAlwaysAllowEnabled": _BOOL,
    "claudeInChromeEnabled": _BOOL,
    "disabledBuiltinTools": (
        # registry: array of string, maxItems 100, deduped and normalised by the client.
        lambda v: _bounded_str_list(v, 100),
        "must be a list of at most 100 non-empty tool patterns"),
    "allowedWorkspaceFolders": (
        # registry: A(Fn([D().min(1), <path object>]), {maxItems: 200}).transform(...) -- a
        # UNION, so BOTH "~/Claude" and {"path": "~/Claude"} are legal and the client rewrites
        # the former into the latter. Unset AND [] both mean unrestricted.
        lambda v: (isinstance(v, list) and len(v) <= 200
                   and all(_folder_entry(e) for e in v)),
        'must be a list of at most 200 folder paths, each a non-empty string or {"path": "...", '
        '"mode": "rw"|"ro", "isDefaultSelected": true|false} '
        "([] and unset both mean unrestricted)"),
    # --- group 4, cost visibility ---
    # Every shape below is quoted from the Desktop 1.40609.0 settings registry, for
    # the same reason as groups 2 and 3: a bound narrower than the vendor's, or another SHAPE,
    # makes a legitimate value unpublishable.
    "inferenceModelPricingEnabled": _BOOL,  # registry: k().optional() -- a plain boolean.
    "inferenceModelPricingMultiplier": (
        # registry: Gn().gt(0).lte(1).optional(). A DISCOUNT off list; it cannot mark up.
        lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v <= 1,
        "must be a number greater than 0 and at most 1 -- it models a DISCOUNT off list "
        "rates and cannot mark up"),
    "inferenceModelPricing": (
        # The requirement names the SHAPE the vendor requires. It deliberately does NOT say what
        # a device does with a partial row -- that is unknown.
        _pricing_rows,
        "must be a LIST of rows, each carrying "
        f"{sorted(PRICING_ROW_FIELDS)} -- name a non-empty model id and the four rates "
        "numbers between 0 and 10000 (USD per million tokens)"),
    # --- group 5; ranges quoted from the vendor's configuration.md ---
    # The Desktop 1.52386.0 registry agrees: relaunchEnforcementHours
    # int().min(0).lte(336), configRecheckIntervalMinutes int().gte(2).lte(30),
    # inferenceStreamIdleTimeoutSec int().min(300).max(1800), claudeAiImport.bannerBehavior
    # enum off|detect|show. (relaunchEnforcementHours also coerces a numeric STRING; the console
    # refuses strings, as for every other integer key.)
    "isClaudeCodeForDesktopEnabled": _BOOL,
    "coworkTabEnabled": _BOOL,
    "disableDeepLinkRegistration": _BOOL,
    "disableBypassPermissionsMode": _BOOL,
    "blockReadsOutsideWorkingDirectories": _BOOL,
    "skipWebFetchPreflight": _BOOL,
    "sessionRetentionHold": _BOOL,
    "sshClientPath": (lambda v: isinstance(v, str) and bool(v.strip()),
                      "must be a non-empty string (the vendor wants the absolute path of an "
                      "OpenSSH ssh program; only non-emptiness is checked here)"),
    # registry (Desktop 1.52386.6): sshTransport enum auto|system-openssh|builtin;
    # microsoftAuthBroker enum auto|disabled|required. The three *SessionRetentionDays ranges
    # and the otlpProtocol enum are from the vendor's docs (configuration.md / telemetry page).
    "sshTransport": (lambda v: v in ("auto", "system-openssh", "builtin"),
                     'must be "auto", "system-openssh" or "builtin"'),
    "microsoftAuthBroker": (lambda v: v in ("auto", "disabled", "required"),
                            'must be "auto", "disabled" or "required"'),
    # Vendor: a non-empty value it does not recognise (e.g. "Standard") is read as off.
    "desktopHome": (lambda v: v in ("standard", "off"), 'must be "standard" or "off"'),
    "claudeAiImport": (_claude_ai_import,
                       "must be an object of enabled/automatic3pImport/exportEnabled booleans, "
                       'bannerBehavior "off"|"detect"|"show", and allowedOrganizationUuids a '
                       "list of UUIDs (at least one field)"),
    "relaunchEnforcementHours": (_int_between(0, 336),
                                 "must be a whole number of hours 0-336 (0 = restart at once)"),
    "configRecheckIntervalMinutes": (_int_between(2, 30),
                                     "must be a whole number of minutes 2-30"),
    "chatSessionRetentionDays": (_int_between(1, 3650), "must be a whole number of days 1-3650"),
    "coworkSessionRetentionDays": (_int_between(1, 3650),
                                   "must be a whole number of days 1-3650"),
    "codeSessionRetentionDays": (_int_between(1, 3650), "must be a whole number of days 1-3650"),
    "inferenceStreamIdleTimeoutSec": (_int_between(300, 1800),
                                      "must be a whole number of seconds 300-1800"),
    # --- keys with a documented bound; shapes only ---
    # Registry, Desktop 1.52386.0: autoUpdaterEnforcementHours int().gt(0).lte(72);
    # builtinToolPolicy values ["allow","ask"] ("ask-session" carries a deprecation notice).
    "autoUpdaterEnforcementHours": (_int_between(1, 72),
                                    "must be a whole number of hours 1-72 (a set value restarts "
                                    "Desktop at the deadline whatever the user is doing; unset "
                                    "is 72 hours and waits until the app is idle)"),
    **{k: _BOOL for k in ("disableAutoUpdates", "disableNonessentialTelemetry",
                          "endUserAttribution", "isDesktopExtensionEnabled",
                          "isDesktopExtensionSignatureRequired", "otlpTracesEnabled",
                          "toolSearchEnabled")},
    "coworkEgressAllowedHosts": (_hosts, _HOST_FORM + '"*" allows every host'),
    # site.yaml copies it out of the console, where nothing fills in a reference.
    "deploymentOrganizationUuid": (lambda v: _text(v) and "${" not in v,
                                   "must be a non-empty string without a ${NAME} reference, "
                                   "or remove the key"),
    "otlpEndpoint": (_https_url, "must be an https:// URL, and not loopback"),
    "otlpProtocol": (lambda v: v in ("http/protobuf", "http/json", "grpc"),
                     'must be "http/protobuf", "http/json" or "grpc"'),
    "banner": (_banner, "must be an object with enabled true|false and text, backgroundColor, "
                        "textColor, linkUrl as strings (the Desktop shows up to 200 characters, "
                        "colours as #RRGGBB, the link as an https URL)"),
    "builtinToolPolicy": (_tool_policy_values,
                          'every value must be "allow" or "ask", not "ask-session" (a tool to '
                          "REMOVE goes in disabledBuiltinTools)"),
    # --- group 6: the data and its registry terms are at _GROUP6_BOOL ---
    **_GROUP6_STRUCTURED,
    **{k: _BOOL for k in _GROUP6_BOOL},
    **{k: (_one_of(*vals), "must be one of " + ", ".join(f'"{v}"' for v in vals))
       for k, vals in _GROUP6_ENUM.items()},
    "codeDefaultPermissionMode": (
        _one_of(*_GROUP6_ENUM["codeDefaultPermissionMode"]),
        'must be "manual", "acceptEdits", "plan", "auto" or "dontAsk", never '
        '"bypassPermissions"'),
    **{k: (_int_between(lo, hi), f"must be a whole number {lo}-{hi}")
       for k, (lo, hi) in _GROUP6_INT.items()},
}


# Registry `remotePolicy: {requiresUserConsent: true}`: Claude Desktop asks a person to approve a
# bootstrap that carries one of these, and applies none of it before. It trusts them without asking
# when `bootstrapUrl` comes from device management, as our device files set it.
USER_CONSENT_KEYS = frozenset({"autoModeRules", "otlpHeadersHelper", "sshClientPath",
                               "sshConfigs"})

# Keys the document CARRIES that cannot currently do anything. Badged on the policy card, never
# refused: validate_fleet sees every intermediate draft and set_policy_key adds ONE key per save,
# so refusing a half-set pair would make BOTH halves permanently unreachable through the typed
# card.
# Add a rule HERE rather than a conditional in the template.
_TOKEN_CAP = ("inferenceMaxTokensPerWindow", "inferenceTokenWindowHours")


def inert_policy_keys(policy: dict) -> set[str]:
    """Permitted keys that are set but inert. The client-side token cap needs BOTH halves; one
    alone leaves you believing a cap is in force when none is.

    WITHIN-SECTION ONLY, deliberately. `modelPrefer1mContext` looks like a candidate but is NOT
    one: through the Office service its condition lives in fleet.inference.model_discovery, which
    this signature cannot see, and through the gateway it is not inert at all (discovery is served
    true -- see the group-2 comment). Widen to the whole fleet section when a cross-section rule
    actually lands (one caller)."""
    if len(present := [k for k in _TOKEN_CAP if k in policy]) == 1:
        return set(present)
    return set()


GATEWAY_TOKEN_TEMPLATE = "Bearer {{gateway_token}}"   # the ONLY permitted headers value
# No `websearch`: a hosted provider needs its key from a helper script on the device, which a
# catalog can't carry. The MCP catalog takes the one form that works, a custom provider.
CONNECTORS = {"microsoft365": {"clientId", "tenantId"}}
ENTRY_KEYS = {"url", "server", "label", "oauth", "headers", "toolPolicy",
              "clientId", "tenantId", "scope", "azureCloud"}
# Before Desktop 2.31226.0, `prefer1m` binds to the FIRST entry only: the vendor's registry said it
# makes the 1M variant the default picker selection "when this entry is the default model (the
# first entry)". From 2.31226.0 it shows one picker entry for each model that sets it.
MODEL_KEYS = {"name", "labelOverride", "supports1m", "prefer1m", "anthropicFamilyTier",
              "isFamilyDefault"}
# addin_gateway_url: the M365 add-in's inference base, read by /bootstrap ONLY when
# the token's aud matches gateway_audience; /cowork-bootstrap never reads it. Unset/empty = the
# add-in shares gateway_url. It lets the add-in use another upstream than a Desktop that reads
# /cowork-bootstrap.
INFERENCE_KEYS = {"gateway_url", "oidc_issuer", "oidc_client_id", "oidc_scopes",
                  "gateway_audience", "models", "model_discovery", "addin_gateway_url"}
ENTRA_ISSUER = re.compile(r"https://login\.microsoftonline\.com/[0-9a-f-]{36}/v2\.0")
NAME = re.compile(r"[a-z0-9][a-z0-9_-]*")
_LOOPBACK = ("127.0.0.1", "localhost", "[::1]")


def _fail(msg: str) -> None:
    raise ConfigError(msg)


def _validate_policy(policy) -> None:
    if not isinstance(policy, dict):
        _fail("fleet.policy must be a mapping of Desktop policy keys")
    keys = set(policy)
    canonical = {POLICY_KEY_ALIASES.get(k, k) for k in keys}
    if len(canonical) != len(keys):
        both = sorted(k for k, new in POLICY_KEY_ALIASES.items() if k in keys and new in keys)
        _fail(f"fleet.policy carries both spellings of {both} -- keep exactly one")
    # Both are collected before failing, so an admin sees every problem at once.
    problems = []
    if extra := [str(i) for i, k in enumerate(policy, 1)
                 if POLICY_KEY_ALIASES.get(k, k) not in PERMITTED_POLICY_KEYS]:
        problems.append(f"fleet.policy carries unpermitted key(s) (entry {', '.join(extra)})")
    # Runs on the keys PRESENT, never on PERMITTED_POLICY_KEYS: an untested key nobody
    # has set costs nothing. Deliberately not an import-time assertion either -- a
    # data-classification gap must not take /spend and sign-in down with it.
    unmeasured = sorted((canonical & PERMITTED_POLICY_KEYS)
                        - GATEWAY_DESKTOP_ACCEPTED - set(GATEWAY_DESKTOP_REFUSED))
    if unmeasured:
        problems.append(
            f"fleet.policy sets {unmeasured}, which nobody has tested against the gateway. The "
            "gateway serves this section to Claude Desktop, and one refused key stops it from "
            "booting. Run scripts/lane-bootgate.sh, then add each "
            "key to GATEWAY_DESKTOP_ACCEPTED or GATEWAY_DESKTOP_REFUSED in fleet.py")
    if problems:
        _fail("; ".join(problems))
    for key, value in policy.items():
        ok, requirement = _POLICY_VALUE_CHECKS.get(POLICY_KEY_ALIASES.get(key, key), (None, ""))
        if ok and not ok(value):
            _fail(f"fleet.policy.{key}: {requirement}")


def _validate_entry(position: int, name: str, entry) -> None:
    p = f"fleet.mcp.catalog (entry {position})"
    if not NAME.fullmatch(name):
        _fail(f"{p}: entry names are lowercase [a-z0-9_-]")
    if not isinstance(entry, dict):
        _fail(f"{p} must be a mapping")
    if entry.get("server") == "websearch":
        _fail(f"{p}: Fleet lane takes no websearch connector, because it can't work there. "
              "Import the fleet section again without it")
    if set(entry) - ENTRY_KEYS:
        _fail(f"{p}: unknown key; allowed: {', '.join(sorted(ENTRY_KEYS))}")
    if ("url" in entry) == ("server" in entry):
        _fail(f"{p}: exactly one of url (remote) or server (built-in connector)")
    if "url" in entry:
        url = entry["url"]
        if not isinstance(url, str) or not url.startswith("https://"):
            _fail(f"{p}.url must be an https:// URL")
        if any(h in url for h in _LOOPBACK):
            _fail(f"{p}.url must not be loopback")
    else:
        server = entry["server"]
        if not isinstance(server, str) or server not in CONNECTORS:
            _fail(f"{p}.server must be one of {sorted(CONNECTORS)}")
        if missing := sorted(CONNECTORS[server] - set(entry)):
            _fail(f"{p}: connector {server} requires {missing}")
    if "label" in entry and not isinstance(entry["label"], str):
        _fail(f"{p}.label must be a string")
    if "toolPolicy" in entry and (why := tool_policy_problem(entry["toolPolicy"])):
        _fail(f"{p}.{why}")
    if "oauth" in entry and entry["oauth"] not in (True, "dcr"):
        _fail(f"{p}.oauth must be true or \"dcr\"")
    if "headers" in entry:
        h = entry["headers"]
        if not isinstance(h, dict) or set(h) != {"Authorization"} \
                or h["Authorization"] != GATEWAY_TOKEN_TEMPLATE:
            _fail(f"{p}.headers may only be {{Authorization: {GATEWAY_TOKEN_TEMPLATE}}} -- "
                  "a literal credential would be served to every device")


def _check_group(path: str, group) -> None:
    if not isinstance(group, str) or not group.strip():
        _fail(f"{path}: the group must be a non-empty string")
    if _SECRET_VALUE.search(group):              # _credential_paths scans values, not keys
        _fail(f"{path}: the group looks like a credential; documents never contain secrets")


def _validate_mcp(mcp) -> None:
    if not isinstance(mcp, dict) or set(mcp) != {"catalog", "grants"}:
        _fail("fleet.mcp must be a mapping with exactly `catalog` and `grants`")
    if not isinstance(mcp["catalog"], dict):
        _fail("fleet.mcp.catalog must be a mapping name -> entry")
    for i, (name, entry) in enumerate(mcp["catalog"].items(), 1):
        _validate_entry(i, str(name), entry)
    if not isinstance(mcp["grants"], dict):
        _fail("fleet.mcp.grants must be a mapping group -> [entry names]")
    for i, (gid, names) in enumerate(mcp["grants"].items(), 1):
        p = f"fleet.mcp.grants (entry {i})"
        _check_group(p, gid)
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            _fail(f"{p} must be a list of catalog entry names")
        for j, n in enumerate(names):
            if n not in mcp["catalog"]:
                _fail(f"{p}[{j}]: unknown catalog entry")


def _model_name(entry):
    """The id of one fleet.inference.models entry. They come in two forms -- a bare string, or
    {name, supports1m, ...} -- and every reader needs the same answer. Returns None for anything
    else; _validate_inference is what turns that into a refusal.

    Shared rather than hand-rolled so the two readers cannot drift. Note what actually protects
    the pricing cross-check's set: `_validate_inference` running FIRST. This helper returns None
    only when the ENTRY is neither str nor dict -- `{"name": []}` returns the raw list, which is
    unhashable. The ordering is the guarantee, not this function."""
    return entry if isinstance(entry, str) else (
        entry.get("name") if isinstance(entry, dict) else None)


def _validate_inference(inf) -> None:
    p = "fleet.inference"
    if not isinstance(inf, dict):
        _fail(f"{p} must be a mapping")
    if set(inf) - INFERENCE_KEYS:
        _fail(f"{p}: unknown key; allowed: {', '.join(sorted(INFERENCE_KEYS))}")
    url = inf.get("gateway_url", "")
    if not isinstance(url, str) or (url and not url.startswith("https://")):
        _fail(f"{p}.gateway_url must be \"\" or an https:// URL")
    aurl = inf.get("addin_gateway_url", "")
    if not isinstance(aurl, str) or (aurl and not aurl.startswith("https://")):
        _fail(f"{p}.addin_gateway_url must be \"\" or an https:// URL")
    if aurl and not (url and inf.get("gateway_audience")):
        _fail(f"{p}.addin_gateway_url needs BOTH gateway_url and gateway_audience set -- it "
              "has no effect without them")
    if not isinstance(inf.get("models", []), list):
        _fail(f"{p}.models must be a list")
    for i, m in enumerate(inf.get("models", [])):
        name = _model_name(m)
        if not isinstance(name, str) or not name:
            _fail(f"{p}.models[{i}] must be a bare id or {{name, ...}}")
        if "[1m]" in name:
            _fail(f"{p}.models[{i}]: never a [1m] suffix here -- CoWork validates ids "
                  "against the Anthropic catalog server-side; use supports1m/prefer1m")
        if isinstance(m, dict) and set(m) - MODEL_KEYS:
            _fail(f"{p}.models[{i}]: unknown key; allowed: {', '.join(sorted(MODEL_KEYS))}")
    if url and not inf.get("model_discovery", False) and not inf.get("models"):
        _fail(f"{p}: model_discovery false with an empty models list serves NO models "
              "(an empty picker on every device)")
    for k in ("oidc_issuer", "oidc_scopes", "oidc_client_id", "gateway_audience"):
        if not isinstance(inf.get(k, ""), str):
            _fail(f"{p}.{k} must be a string")
    if not isinstance(inf.get("model_discovery", False), bool):
        _fail(f"{p}.model_discovery must be true or false")
    issuer = inf.get("oidc_issuer", "")
    if issuer and not plain_url(issuer, local=False):
        _fail(f"{p}.oidc_issuer must be an https:// URL without a user name")


def validate_fleet(fleet) -> None:
    """The whole section. Also the secret guard: a credential-shaped VALUE anywhere in it is
    refused by name of path (the headers template is the only permitted bearer-shaped text)."""
    if not isinstance(fleet, dict) or set(fleet) != {"policy", "mcp", "inference"}:
        _fail("fleet must be a mapping with exactly policy, mcp and inference")
    _validate_policy(fleet["policy"])
    _validate_mcp(fleet["mcp"])
    _validate_inference(fleet["inference"])
    # Cross-section: broker sign-in is Entra-only, so it needs an issuer and a client ID.
    inference = fleet["inference"]
    broker = fleet["policy"].get("inferenceGatewayOidcAuthFlow") == "broker"
    if broker:
        for k in ("oidc_issuer", "oidc_client_id"):
            if not inference.get(k):
                _fail(f"fleet.policy.inferenceGatewayOidcAuthFlow is \"broker\" but "
                      f"fleet.inference.{k} is unset -- broker sign-in is Entra-only")
    # With broker sign-in, or with oauth: true and a client ID, the tenant comes from the issuer's
    # path, so only an Entra issuer works.
    byo = any(e.get("oauth", "dcr") != "dcr" for e in fleet["mcp"]["catalog"].values())
    if ((broker or byo) and (inference.get("oidc_issuer") or inference.get("oidc_client_id"))
            and not ENTRA_ISSUER.fullmatch(inference.get("oidc_issuer", ""))):
        _fail("fleet.inference.oidc_issuer must be "
              "https://login.microsoftonline.com/<tenant>/v2.0 with broker sign-in, or with a "
              "catalog entry that has oauth: true")
    # Cross-section: a rate row for a model fleet.inference.models does not serve can never
    # affect the estimate, and its presence suggests the map is maintained when it is not. The
    # REVERSE is deliberately allowed -- a served model with no row is the normal state, and the
    # client simply omits unpriced models.
    # SKIPPED entirely when model_discovery is on: the picker then serves whatever the gateway
    # advertises, which the document does not list, so `models` is not the served set and may
    # legitimately be empty. Without this the guard would refuse EVERY rate row then -- the
    # exact opposite of what it is for.
    # ORDERING NOTE for whoever edits the Models card: set_models re-validates the whole section,
    # so once a model has a rate row, REMOVING it from fleet.inference.models is refused here.
    # Clear the rows first (saving `[]` is enough -- an empty list is falsy, so this is skipped),
    # then edit the model list, then re-add rows.
    # MATCHING IS CASE-INSENSITIVE, per the registry: "any other value ... matches that exact ID
    # only (case-insensitive)". KNOWN FALSE POSITIVE, accepted: the
    # registry also says a built-in Claude id "covers every dated and provider spelling of that
    # model", so a row named e.g. `us.anthropic.claude-opus-4-8` legitimately prices a model
    # served as `claude-opus-4-8`, and this guard refuses it. Recognising provider spellings would
    # mean carrying Bedrock/Vertex/Foundry id tables we have no way to keep current. If that
    # refusal is ever hit, widen the match here -- do not delete the guard.
    if pricing := fleet["policy"].get("inferenceModelPricing"):
        # TWO rows naming the same model is an ambiguous document: the device picks one and
        # which one is unknown. Refused under the SAME case-insensitive rule the served
        # match uses below -- by that rule `claude-opus-5` and `Claude-Opus-5` ARE one model,
        # so accepting both rows would contradict our own matching. Checked BEFORE the discovery
        # skip -- a duplicate is wrong whether or not `models` is the served set.
        names = [row["name"].strip().lower() for row in pricing]
        if dupes := [i for i, n in enumerate(names) if names.count(n) > 1]:
            _fail("fleet.policy.inferenceModelPricing has more than one row for a model "
                  f"(rows {dupes}) -- model names match case-insensitively, so these are one "
                  "model and the device would pick one of the rows unpredictably; keep "
                  "exactly one")
    if pricing and not fleet["inference"].get("model_discovery"):
        served = {(_model_name(m) or "").strip().lower()
                  for m in fleet["inference"].get("models") or []}
        if unserved := [i for i, n in enumerate(names) if n not in served]:
            _fail(f"fleet.policy.inferenceModelPricing rows {unserved} name a model that "
                  "fleet.inference.models does not serve -- the rows can never affect the "
                  "estimate. If one of those IS served under a bare Claude id, use that bare "
                  "id in the price row: a provider/region spelling such as `us.anthropic.` is "
                  "a KNOWN false positive of this check (see the comment above), and adding "
                  "the prefixed spelling to fleet.inference.models instead would change the "
                  "model picker every device sees")
    for path in _credential_paths(fleet, "fleet"):
        _fail(f"{path} looks like a credential; documents never contain secrets")


# Desktop versions after 4.4212 ignore these since 2026-12-17, and desktopHome replaces them.
ENDED_TAB_KEYS = ("coworkTabEnabled", "chatTabEnabled", "chatAdvancedFileAnalysisEnabled")


def unsigned_extensions(desktop: dict) -> bool:
    """Whether Desktop loads extensions without a signature. Both of its defaults are false, so
    without a signature setting it matters only when extensions are turned on."""
    key = "isDesktopExtensionSignatureRequired"
    return desktop.get(key) is not True and (
        key in desktop or desktop.get("isDesktopExtensionEnabled") is True)


def ended_key_warnings(where: str, keys: dict, served: dict,
                       home: str = "on Fleet lane") -> list[str]:
    """Warnings for the Desktop settings in `keys` that no longer do what they say. `served` is
    everything the same people get, and `home` is where an admin sets desktopHome. With
    desktopHome in `served`, no version that knows it reads the tab keys, so they are harmless."""
    warnings = []
    ended = [k for k in ENDED_TAB_KEYS if keys.get(k) is False]
    if ended and not served.get("desktopHome"):
        warnings.append(
            f"{', '.join(f'{where}.{k}' for k in ended)}: Desktop versions after 4.4212 ignore "
            "this since 2026-12-17 and show chats and tasks to everybody. Set desktopHome "
            f'{home}. The value "off" leaves only Code')
    if keys.get("sessionRetentionHold") is True:
        warnings.append(
            f"{where}.sessionRetentionHold: Desktop versions after 4.4212 ignore this since "
            "2026-12-17, and the retention periods then delete the idle sessions that it kept. To "
            "keep them, set chatSessionRetentionDays, coworkSessionRetentionDays and "
            "codeSessionRetentionDays to 3650, wait until every device has the new periods, and "
            "then remove this key")
    # Newer Desktop versions read the task period under both names.
    if (keys.get("chatSessionRetentionDays") and served.get("desktopHome") != "off"
            and not served.get("coworkSessionRetentionDays")
            and not served.get("taskSessionRetentionDays")):
        warnings.append(
            f"{where}.chatSessionRetentionDays doesn't cover new conversations that are tasks, so "
            "Desktop never deletes them. Set coworkSessionRetentionDays too")
    return warnings


def fleet_warnings(fleet: dict) -> list[str]:
    """What an admin should know about fleet.policy, where the text check has no warning: a choice
    that is less strict than the starter defaults, and a key that newer Desktop versions ignore.
    It never raises: any other type is validate_fleet's to refuse."""
    policy = fleet.get("policy") if isinstance(fleet, dict) else None
    if not isinstance(policy, dict):
        return []
    warnings = ended_key_warnings("fleet.policy", policy, policy)
    if unsigned_extensions(policy):
        warnings.append("fleet.policy.isDesktopExtensionSignatureRequired is not true, so Desktop "
                        "also loads extensions without a signature")
    return warnings


_SHOWN_KEYS = (PERMITTED_POLICY_KEYS | set(POLICY_KEY_ALIASES) | ENTRY_KEYS | MODEL_KEYS
               | INFERENCE_KEYS | _BANNER_KEYS | _FOLDER_KEYS
               | {"policy", "mcp", "inference", "catalog", "grants"})


def _credential_paths(node, path):
    if isinstance(node, dict):
        for i, (k, v) in enumerate(node.items(), 1):
            yield from _credential_paths(
                v, f"{path}.{k}" if k in _SHOWN_KEYS else f"{path} (entry {i})")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _credential_paths(v, f"{path}[{i}]")
    elif isinstance(node, str) and node != GATEWAY_TOKEN_TEMPLATE and _SECRET_VALUE.search(node):
        yield path


def render_mcp_json(fleet: dict) -> str:
    """What the Office service reads as mcp.json (catalog + grants + inference; no `policy` key,
    because the section IS the policy source)."""
    return json.dumps({"catalog": fleet["mcp"]["catalog"], "grants": fleet["mcp"]["grants"],
                       "inference": fleet["inference"]}, sort_keys=True)


def render_policy_json(fleet: dict) -> str:
    return json.dumps(fleet["policy"], sort_keys=True)


def import_fleet(mcp_text: str, policy_text: str) -> dict:
    """A new fleet section from the Office service's two files, mcp.json + policy.json."""
    parsed = {}
    for name, text in (("mcp.json", mcp_text), ("policy.json", policy_text)):
        try:
            parsed[name] = strict_json.loads(text)
        except json.JSONDecodeError as e:
            _fail(f"fleet import: {name} is not JSON ({e.msg} at line {e.lineno})")
    mcp, policy = parsed["mcp.json"], parsed["policy.json"]
    if not isinstance(mcp, dict):
        _fail("fleet import: mcp.json must be an object")
    # Nothing is dropped silently: an in-file `policy` key (or any other) is refused,
    # because policy.json is the policy source and a differing in-file copy is drift.
    if set(mcp) - {"catalog", "grants", "inference"}:
        _fail("fleet import: mcp.json may carry only catalog, grants and inference "
              "(policy comes from policy.json)")
    fleet = {
        "policy": policy,
        "mcp": {"catalog": copy.deepcopy(mcp.get("catalog", {})),
                "grants": copy.deepcopy(mcp.get("grants", {}))},
        "inference": copy.deepcopy(mcp.get("inference", {"gateway_url": ""})),
    }
    validate_fleet(fleet)
    return fleet


# ---- typed operations: each returns a NEW document (the route renders it through
# render_checked like every other save) ------------------------------------------------

def check_fleet_shape(fleet: dict) -> None:
    """Only the parts that the page and the edits below reach into. validate_fleet checks the
    rest on a save, so a version that an older release accepted still opens."""
    mcp, inference = fleet.get("mcp"), fleet.get("inference")
    catalog, grants = (mcp.get("catalog"), mcp.get("grants")) if isinstance(mcp, dict) else (0, 0)
    if not (all(isinstance(part, dict)
                for part in (fleet.get("policy"), inference, catalog, grants))
            and all(isinstance(inference.get(k, ""), str)
                    for k in ("oidc_issuer", "oidc_scopes"))
            and all(isinstance(entry, dict) for entry in catalog.values())
            and all(isinstance(names, list) and all(isinstance(n, str) for n in names)
                    for names in grants.values())):
        _fail("the fleet section is damaged. Import it again on Fleet lane, or start from an "
              "earlier version")


def _fleet_of(document: dict) -> dict:
    fleet = document.get("fleet")
    if not isinstance(fleet, dict):
        _fail("document has no fleet section yet -- import mcp.json + policy.json first")
    check_fleet_shape(fleet)
    return fleet


def _with_fleet(document: dict, fleet: dict) -> dict:
    validate_fleet(fleet)
    new = copy.deepcopy(document)
    new["fleet"] = fleet
    return new


def set_policy_key(document: dict, key: str, value_json: str) -> dict:
    key = POLICY_KEY_ALIASES.get(key, key)   # canonicalize; a save under the old name renames
    if key not in PERMITTED_POLICY_KEYS:
        _fail("fleet.policy: that is not a permitted Desktop policy key")
    try:
        value = strict_json.loads(value_json)
    except json.JSONDecodeError as e:
        _fail(f"fleet.policy.{key}: value is not JSON ({e.msg})")
    fleet = copy.deepcopy(_fleet_of(document))
    for legacy, new in POLICY_KEY_ALIASES.items():
        if new == key:
            fleet["policy"].pop(legacy, None)
    fleet["policy"][key] = value
    return _with_fleet(document, fleet)


def remove_policy_key(document: dict, key: str) -> dict:
    """Drop a key, under either spelling, so devices fall back to its default."""
    key = POLICY_KEY_ALIASES.get(key, key)
    fleet = copy.deepcopy(_fleet_of(document))
    present = [k for k in fleet["policy"] if POLICY_KEY_ALIASES.get(k, k) == key]
    if not present:
        _fail(f"fleet.policy{f'.{key}' if key in PERMITTED_POLICY_KEYS else ': that key'} "
              "is not set")
    for k in present:
        del fleet["policy"][k]
    return _with_fleet(document, fleet)


def upsert_catalog_entry(document: dict, name: str, entry: dict) -> dict:
    fleet = copy.deepcopy(_fleet_of(document))
    fleet["mcp"]["catalog"][name] = {k: v for k, v in entry.items() if v not in ("", None)}
    return _with_fleet(document, fleet)


def remove_catalog_entry(document: dict, name: str) -> dict:
    fleet = copy.deepcopy(_fleet_of(document))
    if name not in fleet["mcp"]["catalog"]:
        _fail("fleet.mcp.catalog: no such entry")
    holders = [g for g, names in fleet["mcp"]["grants"].items() if name in names]
    if holders:
        _fail(f"fleet.mcp.catalog: that entry is still granted to {len(holders)} group(s); "
              "remove the grants first")
    del fleet["mcp"]["catalog"][name]
    return _with_fleet(document, fleet)


def set_grants(document: dict, group: str, names: list[str]) -> dict:
    fleet = copy.deepcopy(_fleet_of(document))
    _check_group("fleet.mcp.grants", group)
    if names:
        fleet["mcp"]["grants"][group] = list(dict.fromkeys(names))
    elif group in fleet["mcp"]["grants"]:
        del fleet["mcp"]["grants"][group]
    else:
        _fail("fleet.mcp.grants: that group has no grant")
    return _with_fleet(document, fleet)


def set_inference(document: dict, fields: dict) -> dict:
    fleet = copy.deepcopy(_fleet_of(document))
    for k, v in fields.items():
        if k not in INFERENCE_KEYS - {"models"}:
            _fail("fleet.inference: not a settable field; allowed: "
                  f"{', '.join(sorted(INFERENCE_KEYS - {'models'}))}")
        if v in ("", None) and k != "gateway_url":
            fleet["inference"].pop(k, None)
        else:
            fleet["inference"][k] = v
    return _with_fleet(document, fleet)


def set_models(document: dict, rows: list) -> dict:
    fleet = copy.deepcopy(_fleet_of(document))
    fleet["inference"]["models"] = rows
    return _with_fleet(document, fleet)


# ---- the effective-for resolver: the Office service's algorithm.
# tests/fixtures/fleet/resolved.json holds what that service serves, and tests/test_fleet.py
# compares resolve() with it. -------------------------------------------------------------

def resolve(fleet: dict, groups: list[str]) -> dict:
    catalog, grants, inf = fleet["mcp"]["catalog"], fleet["mcp"]["grants"], fleet["inference"]
    # Fleet-wide, not per entry: the same OS identity broker the gateway sign-in uses, so a
    # Conditional Access policy requiring a managed device cannot block one and allow the other.
    # Only byo entries can carry it -- the vendor requires tenantId + clientId + scope, which
    # dcr discovery never provides.
    auth_flow = fleet["policy"].get("inferenceGatewayOidcAuthFlow")
    seen: dict[str, None] = {}
    for gid in groups:
        for n in grants.get(gid, []):
            seen.setdefault(n, None)
    granted = [n for n in seen if n in catalog]
    addin = [{k: v for k, v in catalog[n].items() if k != "oauth"} for n in granted
             if not catalog[n].get("server")
             and not (catalog[n].get("oauth") and not catalog[n].get("headers"))]
    cowork = []
    for n in granted:
        e = catalog[n]
        if e.get("server"):
            cowork.append({"name": n, **{k: e[k] for k in
                                         ("server", "clientId", "tenantId", "scope",
                                          "azureCloud", "toolPolicy") if k in e}})
        elif e.get("url"):
            item = {"name": n, "transport": "http", "url": e["url"]}
            if e.get("oauth") == "dcr":
                item["oauth"] = {"mode": "dcr"}
            elif e.get("oauth") and inf.get("oidc_client_id"):
                parts = inf.get("oidc_issuer", "").split("/")
                item["oauth"] = {
                    "mode": "byo", "clientId": inf["oidc_client_id"],
                    "tenantId": parts[3] if len(parts) > 3 else "",
                    "scope": " ".join(s for s in inf.get("oidc_scopes", "").split()
                                      if s != "openid"),
                }
                if auth_flow:
                    item["oauth"]["authFlow"] = auth_flow
            cowork.append(item)
    return {"granted": granted, "cowork": cowork, "addin": addin}

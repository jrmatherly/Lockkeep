"""The key registry: every key a fragment may carry. Data, edited here only. An unknown
key is refused BEFORE the canary would refuse boot. Before you add one here, read what it does in
the Claude Code settings reference (https://code.claude.com/docs/en/settings)."""

from __future__ import annotations

NEVER_SHIP = {"model", "availableModels", "enforceAvailableModels"}

KNOWN_KEYS: dict[str, set[str]] = {
    "base": {"parentSettingsBehavior", "requiredMinimumVersion", "minimumVersion",
             "requiredMaximumVersion", "autoUpdatesChannel", "wslInheritsWindowsSettings",
             "companyAnnouncements", "cleanupPeriodDays"},
    "security": {"permissions", "disableRemoteControl", "allowManagedHooksOnly",
                 "allowedHttpHookUrls", "httpHookAllowedEnvVars", "disableAgentView",
                 "disableBundledSkills", "disableSkillShellExecution", "disableWorkflows",
                 "processWrapper", "disableAutoMode", "allowManagedPermissionRulesOnly",
                 "sandbox"},
    "mcp": {"allowManagedMcpServersOnly", "allowedMcpServers", "deniedMcpServers",
            "strictKnownMarketplaces", "extraKnownMarketplaces", "blockedMarketplaces",
            "enabledPlugins", "pluginSuggestionMarketplaces", "pluginTrustMessage",
            "strictPluginOnlyCustomization", "disableSideloadFlags"},
    "otel": {"env", "otelHeadersHelper"},
}
# Env var NAMES the fragments/lane may set. The ANTHROPIC_DEFAULT* names are listed one by one,
# because Claude Code silently ignores a typo (ANTHROPIC_DEFAULT_OPUS_MODLE) and the canary cannot
# see it, and that would un-pin a model on every device. ANTHROPIC_SMALL_FAST_MODEL is NOT here:
# the vendor deprecated it for ANTHROPIC_DEFAULT_HAIKU_MODEL.
# Credential-named env vars (anything model._SECRET_KEY matches) never ship and need no entry:
# validate.py refuses them by name before consulting this set.
# Refused env names, checked before the registry so the message never says "add it to
# KNOWN_ENV": NONESSENTIAL_TRAFFIC also turns off auto-updates.
REFUSED_ENV = {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"}
KNOWN_ENV = {
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_CUSTOM_MODEL_OPTION", "ANTHROPIC_CUSTOM_MODEL_OPTION_NAME",
    "ANTHROPIC_CUSTOM_MODEL_OPTION_DESCRIPTION",
    *(f"ANTHROPIC_DEFAULT_{fam}_MODEL{sfx}" for fam in ("OPUS", "SONNET", "HAIKU", "FABLE")
      for sfx in ("", "_NAME", "_DESCRIPTION")),
    "CLAUDE_CODE_API_KEY_HELPER_TTL_MS", "CLAUDE_CODE_ATTRIBUTION_HEADER",
    "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "CLAUDE_CODE_ENABLE_TELEMETRY",
    "CLAUDE_CODE_ENHANCED_TELEMETRY_BETA", "CLAUDE_CODE_PLUGIN_KEEP_MARKETPLACE_ON_FAILURE",
    "CLAUDE_CODE_SKIP_ANTHROPIC_AWS_AUTH", "CLAUDE_CODE_SKIP_BEDROCK_AUTH",
    "CLAUDE_CODE_SKIP_FOUNDRY_AUTH", "CLAUDE_CODE_SKIP_MANTLE_AUTH",
    "CLAUDE_CODE_SKIP_VERTEX_AUTH",
    "DISABLE_LOGIN_COMMAND", "DISABLE_LOGOUT_COMMAND", "DISABLE_TELEMETRY", "DO_NOT_TRACK",
    "ENABLE_CLAUDEAI_MCP_SERVERS",
    "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_PROTOCOL", "OTEL_LOGS_EXPORTER",
    "OTEL_METRICS_EXPORTER", "OTEL_METRICS_INCLUDE_VERSION", "OTEL_RESOURCE_ATTRIBUTES",
    "OTEL_LOG_ASSISTANT_RESPONSES", "OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_USER_PROMPTS",
}
# `additionalDirectories` is a valid Claude Code key too, but the console doesn't take it yet.
PERMISSION_KEYS = {"allow", "ask", "deny", "disableBypassPermissionsMode", "defaultMode",
                   "blockReadsOutsideWorkingDirectories"}
MODEL_FAMILIES = ("OPUS", "SONNET", "HAIKU")
MODEL_VARS = (*(f"ANTHROPIC_DEFAULT_{fam}_MODEL" for fam in MODEL_FAMILIES),
              "ANTHROPIC_CUSTOM_MODEL_OPTION")

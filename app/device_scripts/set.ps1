foreach ($s in $slots) {
  $now = Read-Value $s.Path $s.Name
  if ($s.Want -and $now -and $now -cne $s.Want -and $now -cne (Read-Value $record $s.Name)) {
    throw "$($s.Path) already has a value $($s.Name) that these files did not write. Nothing was changed."
  }
}
# These don't connect Claude Desktop to anything, so they don't stop the script. Claude Desktop
# then ignores the ones that the gateway can send:
# https://claude.com/docs/third-party/claude-desktop/mdm#update-keys-and-managed-precedence
$harmless = -split 'disableAutoUpdates releaseChannel autoUpdaterEnforcementHours autoUpdaterIdleRestartHours
  installedUpdateEnforcementHours installedUpdateEnforcementEnabled relaunchEnforcementHours
  configRecheckIntervalMinutes egressProxyUrl egressProxyPacUrl updateViaUpdatesHost disableWslSessions
  claudeCodeProcessWrapperEnabled builtinBrowserClientCertificateHosts remoteFileDownloads
  organizationAnnouncement deploymentLogo disableConfigDeprecationWarnings sshHostProgramsPreinstalled
  deploymentMode disableDeploymentModeChooser'
$desktop = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Claude' -ErrorAction SilentlyContinue
if ($desktop) {
  $foreign = @($desktop.Property | Where-Object { $_ -notin $harmless -and $_ -notin $slots.Name })
  if ($foreign) { throw "Claude Desktop already has a policy ($($foreign -join ', ')). Nothing was changed." }
}
# A registry policy makes Claude Code ignore most of what these files say.
foreach ($file in 'managed-settings.json', 'managed-settings.d') {
  $path = Join-Path $env:ProgramFiles "ClaudeCode\$file"
  if (Test-Path -LiteralPath $path) { throw "Claude Code already has a policy in $path. Nothing was changed." }
}
foreach ($s in $slots) {
  if ($s.Want) {
    # The value before its record: a run that stops between them can start again.
    Write-Value $s.Path $s.Name $s.Want
    Write-Value $record $s.Name $s.Want
  } else {
    Remove-Ours $s
  }
}
Write-Output 'Claude is set to use the gateway'
if ((Read-Value 'HKLM:\SOFTWARE\Policies\Claude' 'deploymentMode') -eq '1p') {
  Write-Output 'Claude Desktop ignores it, because another policy sets deploymentMode to 1p'
}

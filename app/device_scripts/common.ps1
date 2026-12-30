$ErrorActionPreference = 'Stop'
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Run this in 64-bit PowerShell' }
$record = 'HKLM:\SOFTWARE\Lockkeep\Device'
$slots = @(
@SLOTS@
)
# A blank value holds no policy, so it counts as none.
function Read-Value($path, $name) {
  $item = Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction SilentlyContinue
  if ($null -ne $item -and -not [string]::IsNullOrWhiteSpace($item.$name)) { [string]$item.$name }
}
function Write-Value($path, $name, $value) {
  if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
  Set-ItemProperty -LiteralPath $path -Name $name -Type String -Value $value
}
# Only a value that still is what an earlier Set.ps1 wrote.
function Remove-Ours($s) {
  $last = Read-Value $record $s.Name
  if (-not $last) { return }
  if ((Read-Value $s.Path $s.Name) -ceq $last) { Remove-ItemProperty -LiteralPath $s.Path -Name $s.Name }
  Remove-ItemProperty -LiteralPath $record -Name $s.Name
}

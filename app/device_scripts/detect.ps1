foreach ($s in $slots) {
  $now = Read-Value $s.Path $s.Name
  $last = Read-Value $record $s.Name
  $stale = -not $s.Want -and $now -and $now -ceq $last
  # Without the record, Remove.ps1 would leave the value behind.
  if ($stale -or ($s.Want -and ($now -cne $s.Want -or $last -cne $s.Want))) { Write-Output "$($s.Name) differs"; exit 1 }
}
Write-Output 'current'
exit 0

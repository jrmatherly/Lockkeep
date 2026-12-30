foreach ($s in $slots) { Remove-Ours $s }
$kept = @($slots | Where-Object { $_.Want -and (Read-Value $_.Path $_.Name) } | ForEach-Object { $_.Name })
if ($kept) { Write-Output "Kept, because Set.ps1 did not write it: $($kept -join ', ')" }
else { Write-Output 'The gateway settings are removed' }

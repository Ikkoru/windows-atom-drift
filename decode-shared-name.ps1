<#
  Decodes the destination process id from the global atom name that
  SHAllocShared (shlwapi/shcore) creates for a block meant for another
  process, the blocks that carry shell change notifications. Such names
  look like:  -%D4#!`````R(````````P*N````````

  Format, worked out from blocks made toward known processes: after the
  leading '-', each character is 6 bits (code - 0x20, mod 64), least
  significant first, forming one bit stream. The destination process id
  is the 32 bits starting at bit 122 of that stream. The sending
  process is not in the name.
  Usage: .\decode-shared-name.ps1 '<atom name>' ['<atom name>' ...]
#>
param([Parameter(Mandatory, ValueFromRemainingArguments)][string[]]$Name)
foreach ($n in $Name) {
    if (-not $n.StartsWith('-') -or $n.Length -lt 27) { "{0}: not in the expected format" -f $n; continue }
    [System.Numerics.BigInteger]$v = 0
    $body = $n.Substring(1)
    for ($i = $body.Length - 1; $i -ge 0; $i--) { $v = $v * 64 + (([int][char]$body[$i] - 0x20) -band 63) }
    $destPid = [long](($v / [System.Numerics.BigInteger]::Pow(2, 122)) % [System.Numerics.BigInteger]::Pow(2, 32))
    $p = Get-Process -Id $destPid -ErrorAction SilentlyContinue
    '{0}: destination pid {1}{2}' -f $n, $destPid, $(if ($p) { " ($($p.ProcessName))" } else { ' (not running)' })
}

<#
  Counts, per process, the calls that create and delete global atoms
  (ntdll!NtAddAtomEx, ntdll!NtDeleteAtom) and set or remove window
  properties (win32u!NtUserSetProp, NtUserRemoveProp), to find what
  churns the atom table (see atomlists.ps1). cdb attaches to each
  process for -Seconds with pass-count breakpoints, which never stop
  the process; DebugBreakProcess then breaks in, bl reads the counts,
  and cdb detaches.

  Risk: a breakpoint hit in flight at the moment of detach is delivered
  to the process as an unhandled breakpoint and crashes it. Negligible
  at a few calls a second; it crashed explorer.exe while that made
  hundreds a second. Game launchers with anti-cheat (Steam, STOVE) are
  skipped, since a debugger attached to them can be reported as
  cheating: add yours to $skip.

  Blind spots, listed as "Not counted": AppContainer (sandboxed)
  processes that refuse a debugger, whose atoms only a reader inside
  their container sees (appcontainer-churn.ps1); and packaged apps
  suspended in the background (WWAHost, ShellExperienceHost), which cdb
  never finishes attaching to. Bring such an app to the front to count
  it.

  Run elevated to reach elevated processes (ctfmon, taskhostw, tools
  started as administrator):
    powershell -NoExit -ExecutionPolicy Bypass -File "<this folder>\atomcount.ps1"
  Default targets: every process in the console session except the
  skipped ones, this script and its cdb. -Names narrows them by regex;
  -ShellApps picks the shell and packaged-app hosts.
  Needs WinDbg (winget Microsoft.WinDbg).
#>
param([int]$Seconds = 20, [int]$Parallel = 12, [string]$Names = '.', [switch]$ShellApps)
# -ShellApps: the shell's and packaged apps' hosts, the suspects for churn
# that only an AppContainer sees. A switch, because a regex with | passed
# through `powershell -File` from another shell arrives mangled.
if ($ShellApps) { $Names = '^(AccountsControlHost|ShellExperienceHost|WWAHost|FeedbackHub|SystemSettings|explorer|SearchHost|backgroundTaskHost|TextInputHost|StartMenuExperienceHost|ApplicationFrameHost|RuntimeBroker|UserAccountBroker)$' }

$skip = '^(STOVE|StoveCefHelper|stove_watchdog|steam|steamwebhelper|steamservice|cdb|kd|conhost|csrss|winlogon|dwm|fontdrvhost|LsaIso|smss|Registry|System|Idle|Memory Compression)$'
$cdb = Join-Path (Get-AppxPackage Microsoft.WinDbg).InstallLocation 'amd64\cdb.exe'
if (-not (Test-Path -LiteralPath $cdb)) { throw 'cdb not found: install WinDbg (winget install Microsoft.WinDbg)' }
$work = Join-Path $env:TEMP "atomcount-$PID"
New-Item -ItemType Directory -Force -Path $work | Out-Null
Add-Type -Namespace AC -Name K -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a, bool i, int pid);
[DllImport("kernel32.dll")] public static extern bool DebugBreakProcess(IntPtr h);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
'@
@'
bp ntdll!NtAddAtomEx 0n1000000000
bp ntdll!NtDeleteAtom 0n1000000000
bp win32u!NtUserSetProp 0n1000000000
bp win32u!NtUserRemoveProp 0n1000000000
.echo === ATTACHED ===
g
.echo === COUNTS ===
bl
bc *
qd
'@ | Set-Content -LiteralPath "$work\cmds.txt" -Encoding ASCII

$session = (Get-Process -Id $PID).SessionId
$targets = Get-Process | Where-Object { $_.SessionId -eq $session -and $_.Id -ne $PID -and $_.ProcessName -notmatch $skip -and $_.ProcessName -match $Names }
"{0:HH:mm:ss}  counting {1} processes, {2} s each, {3} at a time" -f (Get-Date), @($targets).Count, $Seconds, $Parallel
$results = @()
try {
    for ($i = 0; $i -lt $targets.Count; $i += $Parallel) {
        $batch = $targets[$i..([math]::Min($i + $Parallel, $targets.Count) - 1)]
        $runs = foreach ($p in $batch) {
            $log = "$work\$($p.Id).log"
            $d = Start-Process $cdb -PassThru -WindowStyle Hidden -RedirectStandardOutput $log -ArgumentList '-p', $p.Id, '-cf', "`"$work\cmds.txt`""
            [pscustomobject]@{ Proc = $p; Dbg = $d; Log = $log }
        }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt 60 -and ($runs | Where-Object { -not $_.Dbg.HasExited -and -not (Select-String -LiteralPath $_.Log -Pattern '=== ATTACHED' -Quiet -ErrorAction SilentlyContinue) })) { Start-Sleep -Milliseconds 300 }
        Start-Sleep -Seconds $Seconds
        foreach ($r in $runs) {
            if ($r.Dbg.HasExited) { continue }
            $h = [AC.K]::OpenProcess(0x1F0FFF, $false, $r.Proc.Id)
            if ($h -ne [IntPtr]::Zero) { [void][AC.K]::DebugBreakProcess($h); [void][AC.K]::CloseHandle($h) }
        }
        foreach ($r in $runs) { if (-not $r.Dbg.WaitForExit(30000)) { Stop-Process -Id $r.Dbg.Id -Force } }
        foreach ($r in $runs) {
            $t = Get-Content -LiteralPath $r.Log -ErrorAction SilentlyContinue
            $c = @{}
            foreach ($l in $t) {
                if ($l -match '^\s*\d+ e \S+\s+([0-9a-f]+) \(([0-9a-f]+)\)\s+\S+\s+(\w+)!(\w+)') { $c[$matches[4]] = 1000000000 - [Convert]::ToInt64($matches[1], 16) }
            }
            $err = ($t | Select-String -Pattern 'Cannot debug pid \d+, Win32 error \S+' | Select-Object -First 1).Matches.Value
            $results += [pscustomobject]@{
                Pid = $r.Proc.Id; Name = $r.Proc.ProcessName; Counted = [bool]($t -match '=== COUNTS')
                AtomAdds = $c['NtAddAtomEx']; AtomDeletes = $c['NtDeleteAtom']; PropSets = $c['NtUserSetProp']; PropRemoves = $c['NtUserRemoveProp']; Note = $err
            }
        }
        '{0:HH:mm:ss}  {1} of {2} done' -f (Get-Date), [math]::Min($i + $Parallel, $targets.Count), $targets.Count
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
"Calls per process in $Seconds s (busiest first; blank = not counted):"
$results | Sort-Object { [long]$_.AtomAdds + [long]$_.AtomDeletes } , { [long]$_.PropSets + [long]$_.PropRemoves } -Descending |
    Select-Object -First 25 | Format-Table -AutoSize | Out-String -Width 200
$miss = @($results | Where-Object { -not $_.Counted })
if ($miss) { "Not counted ($($miss.Count)): " + (($miss | ForEach-Object { "$($_.Name) ($($_.Pid))" }) -join ', ') }

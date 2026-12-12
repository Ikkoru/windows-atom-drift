<#
  Measures, and with -Rebalance repairs, the per-processor free lists of
  the session's global atom table.

  The mechanism: the atom table numbers its atoms through a kernel handle
  table, which keeps one free list per logical processor. A deleted
  atom's slot goes onto the list of the processor that deleted it; a new
  atom takes its slot from the list of the processor it is added on.
  When atoms are mostly added on some processors and deleted on others,
  slots drift: some lists hoard thousands, others drain and grow into
  slot numbers past the 16,384 an atom can use (0xC000-0xFFFF). A list
  whose head is such a slot refuses every new atom added on that
  processor, and the refused slot goes back to the head, so it keeps
  failing. Every new atom (SetProp with a string name, clipboard formats
  via OLE, the XAML host behind UAC and credential prompts, and
  SHAllocShared toward another process, which carries every shell
  change notification, so folder views miss creates and deletes until
  F5) then fails with ERROR_NOT_ENOUGH_MEMORY whenever its thread runs
  on such a processor. A restart rebuilds the table.

  The churn that drifts the slots is the shell's change notifications:
  each event's SHAllocShared adds an atom on the notifying process's
  processor, and the receiving process deletes it (SHFreeShared) on its
  own; explorer's CChangeNotify thread receives every event first.

  Measure: on each processor in turn (thread affinity), adds fresh atoms
  until one is refused or -Cap is reached, then deletes them on the same
  processor, which puts them back where they came from. The count is
  that list's usable depth; 0 means the processor refuses new atoms.
  While a shallow list is drained (milliseconds) other programs' new
  atoms on that processor are refused too: do not run this in a loop
  faster than every few seconds.
  -Rebalance: tops every list below -Target up to it, adding atoms on the
  deepest lists and deleting them on the shallow one, then measures
  again.
  -Guard: runs until stopped. Every -Interval seconds (5) it checks each
  list down to -Threshold (100) only; when one is shallower it measures
  fully and rebalances to -Target (300 here), emptiest list first. Each
  open Explorer tab gets its own copy of a change notification, so the
  drift grows with the tabs open, and with many of them a list can
  empty between checks tens of seconds apart: hence the short interval.
  The lists together hold only so many usable slots, so a higher -Target
  leaves donors short. It appends one line per rebalance to -Log
  (atomguard.log beside this script); when a CPU was already refusing,
  or donors ran short, it adds both measurements and the AppContainer
  processes then running, since those are the moments a program failed.
  It also logs AppContainer processes starting and ending, since
  sandboxed apps' atoms are the churn nothing outside a container can
  see, and an "alive" line hourly. The README shows how to run it hidden
  at logon as a scheduled task.
  Needs no admin. Usage: .\atomlists.ps1 [-Cap 2000] [-Rebalance [-Target 500]]
                         .\atomlists.ps1 -Guard [-Interval 5] [-Threshold 100] [-Target 300]
#>
param([int]$Cap = 2000, [switch]$Rebalance, [int]$Target = 500,
      [switch]$Guard, [int]$Interval = 5, [int]$Threshold = 100,
      [string]$Log = (Join-Path $PSScriptRoot 'atomguard.log'))
if ($Guard -and -not $PSBoundParameters.ContainsKey('Target')) { $Target = 300 }

Add-Type @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class AL {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern ushort GlobalAddAtomW(string s);
  [DllImport("kernel32.dll")] static extern ushort GlobalDeleteAtom(ushort a);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
  [DllImport("kernel32.dll")] static extern UIntPtr SetThreadAffinityMask(IntPtr h, UIntPtr mask);
  [DllImport("kernel32.dll")] static extern int GetCurrentProcessorNumber();
  static int serial;
  static string Fresh() { return "atomlists-probe-" + System.Diagnostics.Process.GetCurrentProcess().Id + "-" + (serial++); }
  static UIntPtr Pin(int cpu) {
    var old = SetThreadAffinityMask(GetCurrentThread(), (UIntPtr)(1UL << cpu));
    System.Threading.Thread.Sleep(0);
    return old;
  }
  static void Unpin(UIntPtr old) { SetThreadAffinityMask(GetCurrentThread(), old); }
  static List<ushort> Take(int n) {
    var held = new List<ushort>();
    while (held.Count < n) { ushort a = GlobalAddAtomW(Fresh()); if (a == 0) break; held.Add(a); }
    return held;
  }
  // Usable depth of that processor's list, up to cap; -1 if the thread
  // did not land there.
  public static int Depth(int cpu, int cap) {
    var old = Pin(cpu);
    try {
      if (GetCurrentProcessorNumber() != cpu) return -1;
      var held = Take(cap);
      for (int i = held.Count - 1; i >= 0; i--) GlobalDeleteAtom(held[i]);
      return held.Count;
    } finally { Unpin(old); }
  }
  // Adds up to n atoms on donor, deletes them on target. Returns how many
  // moved. Takes 20 more than it moves and deletes those back on the
  // donor last: if Take stopped at an unusable slot, that slot went back
  // to the head of the donor's list, and only usable slots deleted on
  // top of it keep the donor accepting new atoms.
  public static int Move(int donor, int target, int n) {
    List<ushort> held;
    var old = Pin(donor);
    try { held = Take(n + 20); } finally { Unpin(old); }
    int keep = Math.Min(20, held.Count), moved = held.Count - keep;
    old = Pin(target);
    try { for (int i = keep; i < held.Count; i++) GlobalDeleteAtom(held[i]); } finally { Unpin(old); }
    old = Pin(donor);
    try { for (int i = keep - 1; i >= 0; i--) GlobalDeleteAtom(held[i]); } finally { Unpin(old); }
    return moved;
  }
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint a, bool i, int pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
  [DllImport("advapi32.dll")] static extern bool GetTokenInformation(IntPtr t, int c, IntPtr buf, int l, out int r);
  // True if the process runs in an AppContainer (TokenIsAppContainer).
  public static bool InContainer(int pid) {
    IntPtr p = OpenProcess(0x1000, false, pid); if (p == IntPtr.Zero) return false;
    try { IntPtr t; if (!OpenProcessToken(p, 8, out t)) return false;
      try { IntPtr buf = Marshal.AllocHGlobal(4); int r;
        try { return GetTokenInformation(t, 29, buf, 4, out r) && Marshal.ReadInt32(buf) != 0; }
        finally { Marshal.FreeHGlobal(buf); } } finally { CloseHandle(t); } }
    finally { CloseHandle(p); }
  }
}
'@
[System.Threading.Thread]::BeginThreadAffinity()
$cpus = [Environment]::ProcessorCount

function Measure-Lists {
    $r = @{}
    for ($c = 0; $c -lt $cpus; $c++) { $r[$c] = [AL]::Depth($c, $Cap) }
    $line = ($r.Keys | Sort-Object | ForEach-Object { if ($r[$_] -ge $Cap) { "${_}:$Cap+" } else { "${_}:$($r[$_])" } }) -join ' '
    $bad = @($r.Keys | Where-Object { $r[$_] -eq 0 } | Sort-Object)
    '{0:HH:mm:ss}  usable slots per CPU (capped at {1}): {2}' -f (Get-Date), $Cap, $line
    '           CPUs refusing new atoms: {0}' -f $(if ($bad) { $bad -join ', ' } else { 'none' })
    $script:last = $r
}

function Invoke-Rebalance {
    $depth = @{} + $last
    # Emptiest first: when donors run short, a refusing CPU must not wait
    # behind one that merely runs low.
    foreach ($t in @($depth.Keys | Where-Object { $depth[$_] -ge 0 -and $depth[$_] -lt $Target } | Sort-Object { $depth[$_] }, { $_ })) {
        $need = $Target - $depth[$t]
        foreach ($d in @($depth.Keys | Sort-Object { $depth[$_] } -Descending)) {
            if ($need -le 0) { break }
            $spare = $depth[$d] - $Target
            if ($d -eq $t -or $spare -le 0) { continue }
            $got = [AL]::Move($d, $t, [math]::Min($need, $spare))
            $depth[$d] -= $got; $depth[$t] += $got; $need -= $got
        }
        '  CPU {0}: {1} -> {2}' -f $t, $last[$t], $depth[$t]
    }
    $script:short = @($depth.Keys | Where-Object { $depth[$_] -ge 0 -and $depth[$_] -lt $Threshold } | Sort-Object)
}

# AppContainer processes, as "name(pid)" keyed by pid, for the guard's log.
function Get-Boxed {
    $r = @{}
    foreach ($p in Get-Process) { if ([AL]::InContainer($p.Id)) { $r[$p.Id] = "$($p.ProcessName)($($p.Id))" } }
    $r
}

if (-not $Guard) {
    Measure-Lists
    if ($Rebalance) { Invoke-Rebalance; Measure-Lists }
    [System.Threading.Thread]::EndThreadAffinity()
    return
}

# Guard: every -Interval seconds, check each list down to -Threshold only
# (a shallow check keeps each list drained for the shortest time); when
# one is shallower, measure fully, rebalance to -Target, and log what ran.
function Write-Log([string[]]$lines) { Add-Content -LiteralPath $Log -Value $lines -Encoding UTF8 }
$boxed = Get-Boxed
$beat = Get-Date
Write-Log ('{0:yyyy-MM-dd HH:mm:ss}  guard started (pid {1}): every {2} s, threshold {3}, target {4}' -f (Get-Date), $PID, $Interval, $Threshold, $Target)
Write-Log ('  AppContainer processes: ' + (($boxed.Values | Sort-Object) -join ' '))
while ($true) {
    # Depth is -1 when the thread did not land on that CPU: not a low list.
    $low = @(0..($cpus - 1) | Where-Object { $d = [AL]::Depth($_, $Threshold); $d -ge 0 -and $d -lt $Threshold })
    $now = Get-Boxed
    $started = @($now.Keys | Where-Object { -not $boxed.ContainsKey($_) } | ForEach-Object { $now[$_] })
    $ended = @($boxed.Keys | Where-Object { -not $now.ContainsKey($_) } | ForEach-Object { $boxed[$_] })
    $boxed = $now
    $lines = @()
    if ($started -or $ended) {
        $lines += '{0:yyyy-MM-dd HH:mm:ss}  AppContainer started: {1}; ended: {2}' -f (Get-Date), ($started -join ' '), ($ended -join ' ')
    }
    if ($low) {
        # The cap must stay well above -Target: a donor gives only what the
        # measurement saw above -Target, so a low cap hides the slots the
        # hoarding lists hold.
        $Cap = 2000
        $before = Measure-Lists
        $refusing = @($last.Keys | Where-Object { $last[$_] -eq 0 } | Sort-Object)
        $moves = Invoke-Rebalance
        $head = '{0:yyyy-MM-dd HH:mm:ss}  below {1} on CPU {2}; rebalanced to {3}' -f (Get-Date), $Threshold, ($low -join ', '), $Target
        if ($short) { $head += '; donors ran short, still below {0}: CPU {1}' -f $Threshold, ($short -join ', ') }
        if ($refusing -or $short) {
            $after = Measure-Lists
            if ($refusing) { $head += '; CPU ' + ($refusing -join ', ') + ' had been refusing' }
            $lines += $head
            $lines += @($before | ForEach-Object { "  before $($_.Trim())" }) + @($moves) + @($after | ForEach-Object { "  after  $($_.Trim())" })
            $lines += '  AppContainer processes: ' + (($now.Values | Sort-Object) -join ' ')
        } else { $lines += $head }
    }
    if (((Get-Date) - $beat).TotalHours -ge 1) { $lines += '{0:yyyy-MM-dd HH:mm:ss}  alive' -f (Get-Date); $beat = Get-Date }
    if ($lines) { Write-Log $lines }
    Start-Sleep -Seconds $Interval
}

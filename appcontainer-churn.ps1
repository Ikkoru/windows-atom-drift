<#
  Finds global-atom churn from AppContainer (sandboxed) processes, which
  no other process can see: an atom referenced only by an AppContainer
  is invisible outside it (GlobalGetAtomName and NtQueryInformationAtom
  answer as for a free slot), and many sandboxed processes refuse a
  debugger, so atomcount.ps1 cannot count them either.

  For each AppContainer identity among the running processes, starts a
  small reader inside that same AppContainer (CreateProcess with
  SECURITY_CAPABILITIES naming its SID). The reader snapshots every
  global atom it can read for -Seconds and reports the names that came
  and went. Shell change-notification blocks (SHAllocShared) show up as
  names starting "-%D"; their destination process id can be decoded with
  decode-shared-name.ps1.

  Run in Windows PowerShell 5.1 (powershell.exe), which can compile the
  reader into an .exe; no admin needed:
    powershell -ExecutionPolicy Bypass -File .\appcontainer-churn.ps1 [-Seconds 20]
  The reader and its results live in %TEMP%\appcontainer-churn, made
  readable and writable by ALL APPLICATION PACKAGES so a sandboxed
  reader can use it, and deleted at the end.
#>
param([int]$Seconds = 20)
if ($PSVersionTable.PSVersion.Major -gt 5) { throw 'Run this in Windows PowerShell 5.1 (powershell.exe), not pwsh.' }

$dir = Join-Path $env:TEMP 'appcontainer-churn'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
icacls $dir /grant '*S-1-15-2-1:(OI)(CI)M' | Out-Null

$reader = @'
using System; using System.Text; using System.IO; using System.Collections.Generic;
using System.Runtime.InteropServices; using System.Text.RegularExpressions;
static class C {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern uint GlobalGetAtomNameW(ushort a, StringBuilder b, int n);
  static Dictionary<int, string> Snap() {
    var d = new Dictionary<int, string>(); var b = new StringBuilder(256);
    for (int a = 0xC000; a <= 0xFFFF; a++) { b.Clear(); if (GlobalGetAtomNameW((ushort)a, b, 256) > 0) d[a] = b.ToString(); }
    return d;
  }
  static int Main(string[] args) {
    int secs = int.Parse(args[1]);
    var prev = Snap(); var born = new Dictionary<string, int>(); int snaps = 0;
    var end = DateTime.Now.AddSeconds(secs);
    while (DateTime.Now < end) {
      var cur = Snap(); snaps++;
      foreach (var kv in cur) { string o; if (!prev.TryGetValue(kv.Key, out o) || o != kv.Value) { int c; born.TryGetValue(kv.Value, out c); born[kv.Value] = c + 1; } }
      prev = cur;
    }
    var groups = new Dictionary<string, int>();
    foreach (var n in born.Keys) { var k = Regex.Replace(Regex.Replace(n, "[0-9A-Fa-f]{6,}", "#"), "[0-9]+", "#"); int c; groups.TryGetValue(k, out c); groups[k] = c + 1; }
    var lines = new List<string>();
    lines.Add("  " + snaps + " snapshots; " + prev.Count + " atoms visible at the end; " + born.Count + " distinct names came and went");
    var keys = new List<string>(groups.Keys); keys.Sort((x, y) => groups[y].CompareTo(groups[x]));
    for (int i = 0; i < keys.Count && i < 10; i++) lines.Add("    " + groups[keys[i]] + "  " + keys[i]);
    int s = 0; foreach (var n in born.Keys) { if (s++ >= 3) break; lines.Add("    sample: " + n); }
    File.WriteAllLines(args[0], lines.ToArray());
    return born.Count;
  }
}
'@
$exe = Join-Path $dir 'atomchurn.exe'
Add-Type -TypeDefinition $reader -OutputAssembly $exe -OutputType ConsoleApplication

Add-Type @'
using System; using System.Runtime.InteropServices;
public static class BX {
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint a, bool i, int pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
  [DllImport("advapi32.dll")] static extern bool GetTokenInformation(IntPtr t, int c, IntPtr buf, int l, out int r);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr s);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern bool ConvertStringSidToSidW(string s, out IntPtr sid);
  // The AppContainer SID of a process's token (TokenAppContainerSid), or null.
  public static string ContainerSid(int pid) {
    IntPtr p = OpenProcess(0x1000, false, pid); if (p == IntPtr.Zero) return null;
    try { IntPtr t; if (!OpenProcessToken(p, 8, out t)) return null;
      try { IntPtr buf = Marshal.AllocHGlobal(256); int r;
        try { if (!GetTokenInformation(t, 31, buf, 256, out r)) return null;
          IntPtr sid = Marshal.ReadIntPtr(buf); if (sid == IntPtr.Zero) return null;
          IntPtr s; ConvertSidToStringSidW(sid, out s); return Marshal.PtrToStringUni(s);
        } finally { Marshal.FreeHGlobal(buf); } } finally { CloseHandle(t); } }
    finally { CloseHandle(p); }
  }
  [StructLayout(LayoutKind.Sequential)] struct SECURITY_CAPABILITIES { public IntPtr AppContainerSid; public IntPtr Capabilities; public int CapabilityCount; public int Reserved; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct STARTUPINFO { public int cb; public string r, d, t; public int x, y, w, h, cx, cy, fa, f; public short sw, cb2; public IntPtr r2, i, o, e; }
  [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO si; public IntPtr attr; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr hp, ht; public int pid, tid; }
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr l, int f, IntPtr attr, IntPtr v, IntPtr size, IntPtr prev, IntPtr ret);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CreateProcessW(string app, string cmd, IntPtr pa, IntPtr ta, bool inh, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PI pi);
  [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out int c);
  // Runs exe inside the AppContainer and waits; returns its exit code,
  // or -1000 - Win32 error.
  public static int RunIn(string sidStr, string exe, string args, uint waitMs) {
    IntPtr sid; if (!ConvertStringSidToSidW(sidStr, out sid)) return -1000 - Marshal.GetLastWin32Error();
    var sc = new SECURITY_CAPABILITIES { AppContainerSid = sid };
    IntPtr scp = Marshal.AllocHGlobal(Marshal.SizeOf(sc)); Marshal.StructureToPtr(sc, scp, false);
    IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
    IntPtr list = Marshal.AllocHGlobal(size);
    if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) return -1000 - Marshal.GetLastWin32Error();
    if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x20009, scp, (IntPtr)Marshal.SizeOf(sc), IntPtr.Zero, IntPtr.Zero)) return -1000 - Marshal.GetLastWin32Error();
    var si = new STARTUPINFOEX(); si.si.cb = Marshal.SizeOf(si); si.attr = list;
    PI pi;
    // EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW
    if (!CreateProcessW(exe, "\"" + exe + "\" " + args, IntPtr.Zero, IntPtr.Zero, false, 0x00080000 | 0x08000000, IntPtr.Zero, null, ref si, out pi)) return -1000 - Marshal.GetLastWin32Error();
    WaitForSingleObject(pi.hp, waitMs); int code; GetExitCodeProcess(pi.hp, out code);
    CloseHandle(pi.hp); CloseHandle(pi.ht); return code;
  }
}
'@

try {
    $boxes = [ordered]@{}
    foreach ($p in Get-Process) {
        $s = [BX]::ContainerSid($p.Id)
        if ($s) { if ($boxes.Contains($s)) { if ($boxes[$s] -notcontains $p.ProcessName) { $boxes[$s] += $p.ProcessName } } else { $boxes[$s] = @($p.ProcessName) } }
    }
    '{0:HH:mm:ss}  {1} running AppContainer identities, {2} s each' -f (Get-Date), $boxes.Count, $Seconds
    $i = 0
    foreach ($s in $boxes.Keys) {
        $i++; $out = Join-Path $dir "result$i.txt"
        $code = [BX]::RunIn($s, $exe, "`"$out`" $Seconds", [uint32](($Seconds + 30) * 1000))
        '{0} ({1})' -f ($boxes[$s] -join ', '), $s
        if (Test-Path -LiteralPath $out) { Get-Content -LiteralPath $out } else { "  reader did not run (code $code)" }
    }
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}

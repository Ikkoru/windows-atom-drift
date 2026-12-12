<!-- audience: human -->
# UAC prompts cancel themselves, copy/paste fails, Explorer stops refreshing: global atoms refused per CPU

A Windows 11 failure that builds up over days of uptime and goes away after a restart. The global atom table is nearly empty, yet new atoms are refused on some processors, and everything that needs a new atom fails there. This repository holds the diagnosis and PowerShell tools to check for it and work around it.

Seen on Windows 11 26H2, build 26300.10075, on an Intel Core i9-12900KF (24 logical processors, hybrid P- and E-cores). Reported to Microsoft through Feedback Hub, and discussed on [Super User](https://superuser.com/questions/1942085) and [Microsoft Q&A](https://learn.microsoft.com/en-gb/answers/questions/6096471/windows-11-uac-prompts-crash-in-windows-ui-xamlhos). Other builds and CPUs have not been checked; if you see the same, an issue here saying so helps.

## Symptoms

All intermittent, and more frequent the longer the PC has been running:

- **UAC prompts dim the screen and then cancel themselves** without showing anything. The Application event log (event 1000) shows `consent.exe`, or `CredentialUIBroker.exe` for credential prompts, crashing with exception code `0xc0000409` in `Windows.UI.XamlHost.dll`.
- **Ctrl+C / Ctrl+X / Ctrl+V do nothing** in some attempts.
- **File Explorer does not show new, pasted, renamed or deleted items** until you press F5.
- Dialogs open half-built.

## Check for it

```powershell
powershell -ExecutionPolicy Bypass -File .\atomlists.ps1
```

It prints, for each logical processor, how many new global atoms that processor can still create (capped at 2000), and which processors refuse them outright. A processor showing 0 refuses every new atom right now; one in single digits will soon. Either is the problem described here. Needs no admin.

## Fix and workarounds

1. **Reboot.** This rebuilds the table and clears the fault completely.
2. **Restart Explorer** (Task Manager → Windows Explorer → Restart). In one case the shell Explorer had been churning about 900 atoms a second; after a restart it churned a few per minute, so the lists drift far more slowly. It does not repair lists that have already drained.
3. **Rebalance the free lists**, which repairs the drained lists without a reboot:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\atomlists.ps1 -Rebalance -Target 300
   ```

   It creates atoms on processors with plenty of usable slots and deletes them on the drained ones, which moves usable slots onto their lists. Afterwards no processor refuses. The drift continues, though: in one test, processors topped up to 300 or more were down to 9 and 40 within 12 minutes, so this has to be repeated until the next reboot.
4. **Rebalance automatically.** `atomlists.ps1 -Guard` checks every 5 seconds and rebalances when a processor's list falls below 100 usable slots, emptiest list first. It logs each rebalance to `atomguard.log` beside the script, in full, with the sandboxed apps running at the time, when a processor was already refusing or the other processors had too few spare slots to top every list up. To run it hidden at every logon (no admin needed), run this in PowerShell from the folder holding the script:

   ```powershell
   $script = (Resolve-Path .\atomlists.ps1).Path
   $action = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument "--headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$script`" -Guard"
   $trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
   $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)
   $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
   Register-ScheduledTask -TaskName atomguard -Action $action -Trigger $trigger -Settings $settings -Principal $principal
   Start-ScheduledTask atomguard
   ```

   Remove it with `Unregister-ScheduledTask atomguard`. Stopping or removing the task leaves the script itself running; end it with `Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object CommandLine -match ' -Guard' | ForEach-Object { Stop-Process -Id $_.ProcessId }`.

## What is going on

Windows numbers global atoms through a kernel handle table attached to the window station's atom table (`_RTL_ATOM_TABLE.ExHandleTable`). Like other handle tables, it keeps a **separate free list for each logical processor**:

- A deleted atom's slot goes onto the free list of the processor that deleted it.
- A new atom takes its slot from the free list of the processor it is created on.

When atoms are regularly created on some processors and deleted on others, the free slots migrate. Lists on the deleting processors grow into thousands, while lists on the creating processors drain. A drained list grows by allocating new slots, and those slots get numbers past 16,384, the most an atom can use (atoms are `0xC000`–`0xFFFF`). Such a slot is refused for an atom. The refused slot goes straight back to the head of that processor's list, so every later new atom created on that processor is refused too, until usable slots are freed onto it.

The caller gets `ERROR_NOT_ENOUGH_MEMORY` (8) or `STATUS_NO_MEMORY` (`0xC0000017`), and the atom table itself looks almost empty. In a live kernel dump of an affected PC:

| What | Count |
|---|---|
| Atoms in the global atom table | 278 |
| Free slots | 16,297 |
| Free slots on one processor's list | 9,485 |
| Processors whose list head was past the atom limit | 6 of 24 |

What fails when a new atom is refused:

- **`SetPropW` with a string name that is not yet an atom.** The XAML host behind UAC and credential prompts calls `SHSetWindowSubclass`, which does exactly this. The resulting `E_OUTOFMEMORY` reaches a WIL fail-fast (`xamlhost.cpp`), and `consent.exe` crashes.
- **OLE clipboard operations**, which register atoms.
- **`SHAllocShared` toward another process.** It names each shared block with a new global atom, and every shell change notification travels in such a block. A refused atom means a lost notification, so Explorer windows miss the change until F5.

`SHAllocShared` toward the same process needs no atom and never failed in testing. Measured per processor with thread affinity, `GlobalAddAtom` of a new name and `SHAllocShared` toward another process failed on exactly the same processors, at the same moments.

### What drives the drift

Shell change notifications. Each notification creates an atom (its `SHAllocShared` block) on the sending process's processor, and the receiving process deletes it (`SHFreeShared`) on its own. Every notification passes through Explorer's change-notification thread (`windows_storage!CChangeNotify`). Sender and receiver threads tend to run on different processors, so each notification moves one slot from the sender's processor to the receiver's.

On the PC this was found on:

- The shell Explorer, after days of uptime, was creating and deleting about 900 atoms per second. A restart of Explorer cut that to a few per minute.
- After that, no ordinary process created atoms at all, yet the lists kept draining. The remaining churn was visible only from inside sandboxed (AppContainer) processes. A reader ran in each of the six running AppContainers (Store background task, WebView2/Search, ShellExperienceHost and others), and each saw 4 to 13 notification atoms come and go in 10 seconds, all addressed to Explorer.
- Even with that cut, the lists drained in bursts while Settings (Windows Update) or a Microsoft-account sign-in window was open, and stayed flat while the PC was idle. Closing every File Explorer window did not stop it. The processes `atomcount.ps1` could count during those bursts made only a few atom calls, so the process creating the atoms is not identified.
- **Open File Explorer tabs multiply the churn.** Each tab gets its own copy of every change notification that concerns it, each copy in its own `SHAllocShared` block. With 90 tabs open, File Explorer's window process (the `explorer.exe /factory` one) received about 100 notification atoms a second against about 1 for the shell Explorer. Creating and deleting one file on the Desktop added about 180, and lists topped up to 300 drained to 0 within 30 seconds. Fewer open tabs mean proportionally fewer atoms.

Atoms that only an AppContainer references are **invisible to every process outside it**: `GlobalGetAtomName` and `NtQueryInformationAtom` answer as for a free slot, and the sandboxed processes refuse a debugger. That is why ordinary inspection shows no churn at all while the lists keep draining. `appcontainer-churn.ps1` reads the atom table from inside each running AppContainer to see it.

## Tools

| Script | What it does | Admin |
|---|---|---|
| `atomlists.ps1` | Usable slots per processor; `-Rebalance` moves slots onto drained lists; `-Guard` rebalances automatically and logs | No |
| `atomcount.ps1` | Attaches `cdb` to each process for a few seconds and counts `NtAddAtomEx`, `NtDeleteAtom`, `NtUserSetProp` and `NtUserRemoveProp` calls | For elevated targets |
| `appcontainer-churn.ps1` | Runs a reader inside each running AppContainer and lists atom names that come and go | No (Windows PowerShell 5.1) |
| `decode-shared-name.ps1` | Decodes the destination process id from an `SHAllocShared` atom name (`-%D4#!`…) | No |

`atomcount.ps1` needs WinDbg (`winget install Microsoft.WinDbg`). Read its header first: detaching from a process that is hitting the breakpoints hundreds of times a second can crash it. It skips Steam and STOVE because of their anti-cheat; add your own launchers to its skip list.

## How this was found

1. A Windows Error Reporting full dump of `consent.exe` showed the fail-fast with `0x80070008` in `XAMLHostWindowImpl::_CreateHostWindow`.
2. A live `cdb` trace of the credential broker showed `SetPropW` failing with `STATUS_NO_MEMORY`, set from kernel mode.
3. Probes showed that `SetPropW` with integer atoms never failed, while with new string names it failed intermittently, like `GlobalAddAtom` of new names.
4. A live kernel dump (Sysinternals LiveKD `-ml`) showed the 278-atom table and its handle table's per-processor free lists, read with a WinDbg JavaScript walker.
5. Per-processor probes with thread affinity confirmed which processors refuse.
6. `cdb` stacks of Explorer's atom deletes all ran through `CChangeNotify::_OnNotifyEvent` → `SHFreeShared`.

## License

MIT, see `LICENSE`.

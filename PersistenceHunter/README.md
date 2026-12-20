# WinAuditTool

**WinAuditTool** is a read-only PowerShell tool that audits Windows persistence mechanisms and highlights entries that may be used to maintain unauthorized access.

It collects autostart and persistence entries, resolves the executable or script behind each entry, checks its digital signature and file location, and assigns a risk level.

## What It Checks

- **Registry autoruns:** `Run`, `RunOnce`, `RunServices`, and Explorer policy autorun keys.
- **Winlogon:** `Userinit`, `Shell`, `Taskman`, `AppSetup`, and `VmApplet` values.
- **IFEO / SilentProcessExit:** debugger and monitor-process entries.
- **AppInit and legacy startup:** `AppInit_DLLs`, `Load`, and `Run`.
- **COM hijacking:** per-user COM server registrations that may override system-wide registrations.
- **Scheduled Tasks:** executable actions and COM-handler actions.
- **Services:** service executable paths, `ServiceDll` values, and suspicious service configurations.
- **Startup folders:** startup shortcuts and files across user profiles.
- **WMI event subscriptions:** permanent event filters, consumers, and bindings.
- **BITS jobs:** Background Intelligent Transfer Service jobs.
- **Accessibility binaries:** Windows accessibility program paths such as Sticky Keys and Utility Manager.
- **PowerShell profiles:** profile scripts for Windows PowerShell 5.1 and PowerShell 7.

## How It Works

1. **Collects persistence entries** from the Windows Registry, Task Scheduler, Services, WMI, BITS, startup folders, and PowerShell profile locations.
2. **Resolves command lines** to identify the executable, script, DLL, or other file that is actually referenced.
3. **Inspects the target file** where available:
   - Checks whether the file exists.
   - Verifies its Authenticode signature and publisher.
   - Flags signature hash mismatches.
   - Examines file paths and command-line arguments for suspicious indicators.
4. **Calculates a risk score** using indicators such as unsigned files, invalid signatures, unusual locations, missing files, LOLBin usage, suspicious arguments, and collector-specific risk.
5. **Reports every collected entry** as `High`, `Medium`, or `Low`. A risk score is an investigative priority, not proof that a file is malicious.

## Risk Levels

| Level | Score |
|---|---:|
| High | 6 or higher |
| Medium | 3–5 |
| Low | 0–2 |

## Requirements

- Windows 10/11 or Windows Server
- Windows PowerShell 5.1 or later
- Administrator privileges recommended for the broadest coverage

Some checks, including WMI event subscriptions, require an elevated PowerShell session. Without administrator privileges, those checks are skipped and the report records the limitation. Unloaded user registry hives are not scanned.

## Run

Open PowerShell in the folder containing the script:

```powershell
powershell -ExecutionPolicy Bypass -File .\WinAuditTool.ps1
```

Run PowerShell as **Administrator** for the most complete audit.

## Output

By default, WinAuditTool creates a timestamped results folder on the Desktop containing:

- **HTML report** — default report, opened automatically when available.
- **JSON / CSV reports** — optional machine-readable formats.
- **Log file** — scan activity, skipped checks, and errors.
- **SHA256 hashes** — hashes for files associated with Medium and High findings.
- **VirusTotal ZIP** — copies of selected suspicious files for optional manual submission. No files are uploaded automatically.

To select report formats or an output folder:

```powershell
.\WinAuditTool.ps1 -Format Html,Json,Csv -OutputDirectory "C:\Audit"
```

## Safety

- The audit is read-only: it does not remove persistence entries or change Windows settings.
- It does not execute the files it discovers.
- Report files are written to a separate results directory.
- VirusTotal submission is manual. Review the files before uploading; submitted files may be shared with the service and its partners.

**Note:** WinAuditTool is an auditing aid. Review findings in context before taking action. Legitimate software can use persistence mechanisms and may be flagged for investigation.

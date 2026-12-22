**English** · [Русский](USAGE.ru.md)

# GHAC usage details

The [README](../README.md) covers a normal run. This page is for automation and for reading reports closely.

## Command line

Open PowerShell in the folder with both files. This example collects one day without questions. Replace `<version>` with the version in the file name.

```powershell
.\Run-GHAC-v<version>.cmd -Profile Standard -Days 1 -NonInteractive
```

| Parameter | Meaning |
| --- | --- |
| `-Profile` | `Standard` (default) or `Extended` |
| `-Days` | Event window: 1, 3, 7, 14, 30 (default), 60 or 90 |
| `-Modules` | Optional modules in quotes, separated by commas: `"SQLServer,Domain"`. None by default |
| `-OutputDirectory` | Absolute path to a folder for the ZIP. The desktop by default. A drive root is not accepted |
| `-NonInteractive` | Ask nothing and use the given values and defaults |
| `-Quiet` | Reduce console output. Questions still appear without `-NonInteractive` |
| `-NoColor` | Console output without colors |
| `-KeepWorkingDirectory` | Keep the unpacked working folder next to the ZIP |
| `-AllowUnsupported` | Try to run on an unsupported Windows version |

The launcher selects 64-bit Windows PowerShell 5.1 and uses an execution policy bypass for that process only.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Completed. Check the warnings in the summary |
| 1 | Fatal error |
| 2 | Partial collection, or the launcher did not find the script |
| 3 | Cancelled, or the launcher did not find PowerShell |

Check that a new ZIP exists as well as the exit code.

## Optional modules

| Module | Collects |
| --- | --- |
| `SQLServer` | SQL Server services, instances and the end of each ERRORLOG |
| `RDPWinRM` | Remote Desktop settings and firewall rules, open ports, WinRM configuration |
| `BitLockerRestore` | BitLocker status without keys, restore points, shadow copies |
| `CryptoPro` | CryptoPro products, DLL versions and signatures |
| `EnterpriseSecurity` | Registered antivirus products, security services, file system filters |
| `Domain` | Domain controller discovery, secure channel, time service, computer group policy |
| `DisplayWindows` | Display geometry and window positions, without window titles |

## Access

- **LIMITED** uses the current user's permissions. Use it in the affected user's session when investigating WAM sign-in issues.
- **FULL** requires elevation and allows protected checks.

Both profiles run with either access level. Restarting as administrator keeps the chosen output folder. Select the other settings again.

Run the launcher from a trusted local folder. Save the ZIP to a private Windows folder with ACL support, such as one on an NTFS drive. FAT and exFAT drives are not accepted. Avoid network shares and synchronized desktops. If you elevate with a different administrator account, only that account and other administrators can open the ZIP.

## Reading the reports

- Windows Update history includes all retained local entries. Boot history and retained CBS archives use separate 90-day windows.
- `summary/Collection_Summary.txt` lists the DISM, SFC and CHKDSK results. UNKNOWN means that GHAC did not recognize the text, for example from SFC on Windows in another language. Read the named file.
- `state/Damaged_System_Files.csv` appears when DISM or SFC named damaged files during this run.
- A CSV without records holds one `Note` column that says so.
- If the ZIP cannot be created, GHAC keeps the collected files and shows their folder. They are not encrypted. Delete them when you no longer need them.
- CHKDSK runs in read-only mode. It can stop at the first serious error, and on a disk in use it can report errors that are not real. Exit code 3 means that it found errors and did not fix them, or could not check the disk.
- Text in CSV files that a spreadsheet could run as a formula gets a leading apostrophe.
- Service and startup paths exclude arguments. An unquoted path with spaces may be truncated if it has no known extension such as `.exe`.
- Keep packages and extracted reports out of Git.

## Checksums

SHA-256 values for each version are in the [release notes](https://github.com/JxhnnyUt8h/GHAC/releases). To check a downloaded file, run `Get-FileHash <file>`.

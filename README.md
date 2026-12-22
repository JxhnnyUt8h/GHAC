**English** · [Русский](README.ru.md)

# Give Her Another Chance (GHAC)

**Windows Diagnostic Collector · Deus & Umbra**

GHAC gathers the evidence you need to investigate a Windows problem into one ZIP: event logs, hardware and disk state, drivers, services and updates. There is nothing to install. It does not diagnose the problem for you, and it does not send the ZIP anywhere.

Use it when a PC crashes, freezes or fails to update, or when you are helping someone else with theirs.

**Requires** 64-bit Windows 10 22H2, Windows 11, or Windows Server 2016 or later. The PowerShell it needs is already part of Windows.

## Quick start

1. Download the `.cmd` and `.ps1` files from the [latest release](https://github.com/JxhnnyUt8h/GHAC/releases/latest). Keep both in one local folder and do not rename them.
2. Double-click the `.cmd` file and press Enter at each question to accept the defaults. A Standard run usually takes 1 to 5 minutes.
3. Open the ZIP on your desktop and start with `summary/Collection_Summary.txt`.

Windows may warn you about a file downloaded from the internet. GHAC is a readable script, so you can check it before you run it. The launcher allows the script to run for this one launch and does not change the PowerShell policy on your computer.

Administrator rights are optional. Without them GHAC skips protected checks and lists them in the log. To include them, choose **Restart as Administrator** before collection starts.

![Compatibility check and collection period selection](docs/images/GHAC-start.png)

In this example, collection succeeded. DISM and SFC found damage in Windows, while CHKDSK found no file system errors.

![Windows health check results from an Extended run](docs/images/GHAC-result.png)

## Before you share the ZIP

**The ZIP is private data and is not encrypted.** Look through it first, send it only to someone you trust, and never attach it to a public issue.

- **It contains** your computer name (also in the ZIP file name), user names, file paths, IP and MAC addresses, serial numbers, installed software and the text of event messages.
- **It leaves out on purpose** saved passwords, BitLocker recovery keys, browser data, documents, email messages, the contents of memory dumps and the Windows Security log.
- **Common passwords and tokens** in event messages are masked when GHAC recognizes them. It cannot recognize all of them.

## Standard or Extended

| Profile | Use it for | Usual time |
| --- | --- | --- |
| **Standard** (default) | Most problems. Errors and warnings from the event logs, hardware, disks, services, drivers, network, software, Defender, Office and update history | 1 to 5 minutes |
| **Extended** | Suspected damage to system files, updates or the disk. Everything in Standard, plus DISM, SFC and CHKDSK checks and Windows servicing logs | 10 to 30 minutes or longer |

During DISM, SFC and CHKDSK the timer also shows the percentage as soon as the tool reports it.

Run Extended as administrator, otherwise its main checks are skipped.

> [!NOTE]
> DISM, SFC and CHKDSK only check. GHAC does not repair anything. On a disk in use, CHKDSK can report errors that are not real, so confirm them before repairing.

By default GHAC looks at the last 30 days. You can choose from 1 to 90 days, and add [optional modules](docs/USAGE.md#optional-modules) for SQL Server, Remote Desktop, BitLocker, domain and other cases.

## What is in the ZIP

```text
README.txt    description of the files in this package
summary/      start here: result, event counts, timeline, collection log
events/       Windows events as CSV tables
state/        hardware, disks, drivers, services, network, updates
modules/      optional modules, only if you selected any
```

1. Check `summary/Collection_Summary.txt` for failed or skipped steps and, after an Extended run, for the DISM, SFC and CHKDSK results.
2. Find the day of the problem in `summary/Events_Timeline_By_Day.csv`.
3. Read the matching records in `events/` and compare them with `state/`.

A completed collection does not mean that Windows is healthy. It means that the evidence was collected.

## More

[Command line and details](docs/USAGE.md) · [Change history](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [MIT License](LICENSE)

> You gave her a chance. Now feed the Deep.

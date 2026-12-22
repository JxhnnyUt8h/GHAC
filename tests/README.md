# GHAC regression tests

Run from the repository root in a separate shell process. Windows PowerShell 5.1 x64 is the release target.

```powershell
powershell.exe -NoProfile -NonInteractive -File .\tests\Run-Tests.ps1
pwsh -NoProfile -NonInteractive -File ./tests/Run-Tests.ps1
```

The runner selects the single versioned collector in the repository root. Use `-Collector` with a specific PS1 path to test another build alongside its matching CMD. A parse error, missing test target or failed assertion stops the run with a nonzero exit code. The success line gives the count and engine version.

## Scope

- **Contract** checks the CLI, defaults, module choices, launcher, package names, durations and lifecycle decisions at fixed dates.
- **Evidence** checks synthetic TLS settings, Schannel events, ECC, join field selection, Windows Update pagination, SFC decoding, CBS filtering and UTF-8 BOM output.
- **Status** checks unavailable event channels, privilege guards, error handling, native exit codes and continuation after failure.
- **Collection** exercises the 2.10 dispatcher with fake steps. It checks the 2.9.5 order, module gates and service query reuse. Earlier builds run the other suites.
- **Audit** tests mixed native output, localized errors, argument binding, SQL log collisions and domain command failures in isolation.
- **Privacy** tests filtering, CBS counts, partial source failure, archive collision and Windows permissions. On GitHub-hosted Windows Desktop CI it also runs the real Standard launcher once. It checks archive contents and status agreement, allows explicitly reported partial results and deletes local diagnostics without publishing artifacts.
- **Health** checks the DISM, SFC and CHKDSK verdicts, damaged file names from CBS.log, empty CSV notes, event limits and the task and dump lists.
- **Packaging** runs the final reporting and ZIP code in a fresh temporary directory with synthetic counters. It checks both cleanup modes, summary contents, the archive checksum and that a failed ZIP keeps the collected files.

The runner parses the collector and loads selected functions and named steps. Run only trusted code. Local unit tests simulate event, registry and update inputs. Child processes run the current PowerShell executable with fixed test commands. Temporary output is removed in a finally block. No external modules, administrator privileges or diagnostic ZIPs are needed.

These tests do not run the entire collector, Windows scans or real CAB extraction. Keep Windows integration checks for releases. Use synthetic fixtures only. Never commit machine reports.

When moving a named step into a function, update its binding in the tests while retaining the expected report fields and behavior. Reproduce a failure on an isolated copy before changing an expectation.

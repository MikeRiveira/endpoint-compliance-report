# Endpoint Compliance Report

[![Tests](https://github.com/MikeRiveira/endpoint-compliance-report/actions/workflows/tests.yml/badge.svg)](https://github.com/MikeRiveira/endpoint-compliance-report/actions/workflows/tests.yml)
[![CodeQL](https://github.com/MikeRiveira/endpoint-compliance-report/actions/workflows/codeql.yml/badge.svg)](https://github.com/MikeRiveira/endpoint-compliance-report/actions/workflows/codeql.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Turn the device export from any RMM or MDM into one compliance report:** missing and failed patches, antivirus that's off, disks that aren't encrypted, operating systems out of support, and machines that stopped checking in. Results are grouped by store, so you can see which site needs attention first.

It reads plain CSV or JSON, so it works with whatever you already run: NinjaOne, Atera, Action1, Datto RMM, N-able, ConnectWise, Kaseya, Syncro, Intune, or a spreadsheet. No API keys, no agent, no extra dependencies.

> I built this for my work as IT Manager for a dealership group with 500+ endpoints across six stores. The sample data uses a fictional company, **Demo Auto Group**.

![HTML report](docs/report.png)

---

## Quick start

```bash
git clone https://github.com/MikeRiveira/endpoint-compliance-report
cd endpoint-compliance-report
pip install .

endpointcheck samples/*.csv --as-of 2026-11-28 --html report.html
```

```text
14 device(s), 4 fully compliant (29%)

Site                   Devices  OK %  Fail  Warn
Corporate                    2    50     1     0
Harbor Point Honda           4    25     2     1
Maple Kia                    4    25     3     0
Seaview Ford                 4    25     2     1

HP-FI-01  [FAIL]  Harbor Point Honda  Windows 10 Pro 10.0.19045
  FAIL  Patches     2 failed update(s)
  FAIL  Encryption  disk is not encrypted
  FAIL  OS support  Windows 10 support ended 2025-10-14
HP-SALES-02  [FAIL]  Harbor Point Honda  Windows 11 Pro 10.0.26100
  WARN  Patches     3 update(s) waiting
  FAIL  OS support  Windows 11 24H2 support ended 2026-10-13
  WARN  Reboot      waiting for a reboot to finish updates
```

The three sample files use three different column styles, the way real exports do, and are combined into one report. You can also open the [sample HTML report](docs/sample-report.html).

## Using your own exports

1. Export your device list from your RMM or MDM as CSV (or JSON). Most have this on the device list page, or as a scheduled report.
2. Check that the columns were recognized:
   ```bash
   endpointcheck my-export.csv --show-mapping
   ```
   ```text
   my-export.csv:
     hostname         Machine Name                 Device name
     site             Customer                     Store, site or customer
     last_seen        Last Seen                    Last time the agent checked in
     pending_patches  Missing Updates              Number of missing updates
     failed_patches   (not found)                  Number of failed updates
     ...
   ```
3. Map anything it missed:
   ```bash
   endpointcheck my-export.csv --map last_seen="Agent Last Ping" --map site="Store Name"
   ```
4. Combine exports from different tools (for example your RMM for Windows and your MDM for Macs) by passing several files.

The tool matches dozens of common column names (`Last Contact`, `Last Seen`, `Last check-in`, `LastSyncDateTime`...) and many value styles (`Fully Encrypted`, `Yes`, `Protection On`, `11/28/2026 8:02 AM`, `3 days ago`, Unix timestamps). Checks only run when the export has the column for them, so a basic export still gives a useful report.

## What it checks

| Check | Fails when | Warns when |
|---|---|---|
| **Check-in** | | the device hasn't checked in for 30+ days (`--offline-days`) |
| **Patches** | updates failed, or nothing installed for 35+ days (`--patch-days`) | updates are waiting (`--max-pending`) |
| **Antivirus** | no antivirus or EDR reported, or it's disabled or out of date | |
| **Encryption** | a workstation or laptop isn't encrypted (BitLocker, FileVault) | a server isn't encrypted, or the status is unknown |
| **OS support** | Windows 7, 8.1, 10, an expired Windows 11 release, an old Windows Server, or a macOS version Apple no longer patches | support ends within 180 days (`--eol-warn-days`) |
| **Reboot** | | the device is waiting for a reboot to finish updates |

Support dates live in [`endpointcheck/lifecycle.toml`](endpointcheck/lifecycle.toml), so they're easy to update when Microsoft or Apple publish new ones. If you pay for Windows 10 Extended Security Updates, add `--windows10-esu`.

## Output

| Option | Gives you |
|---|---|
| (default) | Summary by site, then every device with a problem |
| `--all` | Also lists devices that passed |
| `--html report.html` | A single self-contained page with summary cards, a per-site bar and a filterable device list. Fine to email or attach to a ticket |
| `--csv report.csv` | One row per device, for Excel |
| `--json report.json` | Everything, for dashboards or other scripts |
| `--fail-on warn` | Exit code 1 on warnings too, for scheduled jobs (default: failures only; `never` to always exit 0) |

## Ideas for using it

- **Monthly compliance review:** run it on the first of the month and attach the HTML report to your IT meeting notes.
- **Cyber insurance and audits:** insurers and the FTC Safeguards Rule ask about patching, encryption and endpoint protection. This gives you a dated report per site.
- **Agent hygiene:** the offline list finds dead agents and devices that should be retired (and may still be using a license).

## Tests

```bash
pip install -e ".[test]"
pytest
```

58 tests cover column detection, date and status parsing, every check, and the outputs. CI runs them on Python 3.11 to 3.13, plus CodeQL.

## Related projects

- [IT Admin Tools for Microsoft 365](https://github.com/MikeRiveira/it-admin-scripts): PowerShell for licenses, MFA gaps, vendor access and offboarding
- [Domain Security Checker](https://github.com/MikeRiveira/domain-security-checker): daily SPF, DKIM and DMARC checks
- [Dealership IT Playbooks](https://github.com/MikeRiveira/dealership-it-playbooks): runbooks for outages, ransomware and onboarding

## License

[MIT](LICENSE)

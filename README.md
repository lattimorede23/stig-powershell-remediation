# STIG PowerShell Audit & Remediation

![Language: PowerShell](https://img.shields.io/badge/Language-PowerShell-5391fe?style=flat-square) ![Platform: Windows 11](https://img.shields.io/badge/Platform-Windows%2011-0078d4?style=flat-square) ![Framework: DISA STIG](https://img.shields.io/badge/Framework-DISA%20STIG-5266a5?style=flat-square)

A PowerShell utility for selected Windows 11 security configuration checks based on the DISA STIG V2R7 lab. It records each observed setting, optionally applies supported fixes, rechecks the setting, and exports a timestamped CSV.

| 9 checks | Audit-only by default | CSV reporting |
| :---: | :---: | :---: |
| 8 shared with the lab; 1 additional | Explicit opt-in for changes | Before / after / status |

## Controls covered

| STIG ID | Check | Scope |
|---|---|---|
| WN11-00-000031 | BitLocker pre-boot PIN | Policy settings only |
| WN11-00-000032 | BitLocker minimum PIN length | Policy settings only |
| WN11-00-000036 | Account lockout threshold | Audit and optional fix |
| WN11-SO-000020 | Restrict anonymous SAM enumeration | Audit and optional fix |
| WN11-00-000060 | Built-in Administrator renamed | Audit and optional fix |
| WN11-00-000065 | Guest account disabled | Additional check outside the ten-control lab |
| WN11-00-000085 | Guest account renamed | Audit and optional fix |
| WN11-AU-000500 | Audit logon events | Audit and optional fix |
| WN11-00-000055 | Alternate OS boot restriction | Manual review; no boot changes |

**Excluded from automation:** WN11-00-000030 (full-disk encryption) and WN11-00-000035 (application allowlisting). Both require separate checks and are not counted as compliant by this script.

See the [manual Windows 11 STIG hardening lab](https://github.com/lattimorede23/windows11-stig-hardening-lab) for findings and evidence.

## Usage

Run [Invoke-STIGRemediation.ps1](./Invoke-STIGRemediation.ps1) from an elevated 64-bit PowerShell console on a disposable English-language Windows 11 lab VM. Take a recovery snapshot first. Do not run remediation on a production or managed endpoint.

```powershell
# Audit settings without changing them
.\Invoke-STIGRemediation.ps1

# Preview proposed configuration changes
.\Invoke-STIGRemediation.ps1 -Remediate -WhatIf

# Explicitly apply supported changes and recheck the settings
.\Invoke-STIGRemediation.ps1 -Remediate -Confirm
```

Reports are written to the current directory by default. Specify an existing directory with `-OutputDirectory`. Both modes create a CSV file.

## Report format

The following rows are **illustrative examples**, not a captured execution or evidence of successful remediation.

```csv
STIG_ID,Control,Before,After,Status,Timestamp
WN11-00-000036,Account Lockout Threshold,10,3,REMEDIATED,YYYY-MM-DD_HH-mm-ss
WN11-SO-000020,Restrict Anonymous SAM,1,1,COMPLIANT,YYYY-MM-DD_HH-mm-ss
WN11-00-000055,No Alternate OS,1 Windows boot loader(s),Manual boot configuration and firmware review required,REVIEW REQUIRED,YYYY-MM-DD_HH-mm-ss
```

A policy setting alone does not demonstrate live BitLocker protection. Policy-only checks are marked **POLICY CONFIGURED - VERIFY ENFORCEMENT** rather than compliant. Errors and inconclusive checks are marked **REVIEW REQUIRED**.

## Validation and limitations

The companion lab contains the original manual assessment evidence. The revised audit-only mode, verification logic and CSV export require execution testing in a Windows 11 VM before operational use. This tool is not a full STIG scanner, does not establish system-wide compliance, and does not replace manual review or SCAP results.

**Author:** Derrick Lattimore Jr.

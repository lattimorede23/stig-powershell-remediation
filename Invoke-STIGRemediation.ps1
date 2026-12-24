#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Selected Windows 11 STIG configuration checks with optional remediation.
.DESCRIPTION
    Audit-only by default. Use -Remediate to apply supported configuration changes.
    Eight checks overlap with the manual lab; guest-account disablement is additional.
    Disk encryption and application allowlisting remain separate manual checks.
    Policy checks do not prove operational BitLocker protection.
    English Windows output is required for the net accounts and auditpol checks.
.NOTES
    Author: Derrick Lattimore Jr.
    Run in a disposable Windows 11 lab VM, with a recovery snapshot.
    This is a scoped configuration utility, not a full STIG scanner.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [switch]$Remediate,
    [string]$OutputDirectory = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'
$timestamp = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'
$report = [System.Collections.Generic.List[PSCustomObject]]::new()
$fvePath = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
$lsaPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'

function Add-Result {
    param($Id, $Control, $Before, $After, $Status)
    $report.Add([PSCustomObject]@{
        STIG_ID = $Id
        Control = $Control
        Before = $Before
        After = $After
        Status = $Status
        Timestamp = $timestamp
    })
}

function Read-RegistryValue {
    param($Path, $Name)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $properties = Get-ItemProperty -LiteralPath $Path
    $property = $properties.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $null
}

function Set-RegistryDword {
    param($Path, $Name, $Value)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

function Invoke-NativeChecked {
    param([string]$Program, [string[]]$Arguments)
    $output = & $Program @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "$Program failed (exit $LASTEXITCODE): $output"
    }
    return ($output -join [Environment]::NewLine)
}

function Get-LocalAccountByRid {
    param([int]$Rid)
    $matches = @(Get-LocalUser | Where-Object { $_.SID.Value -like "*-$Rid" })
    if ($matches.Count -ne 1) { throw "Expected exactly one local account with RID $Rid." }
    return $matches[0]
}

function Invoke-ControlCheck {
    param(
        [string]$Id,
        [string]$Control,
        [scriptblock]$ReadState,
        [scriptblock]$TestState,
        [scriptblock]$ApplyFix,
        [switch]$PolicyOnly
    )
    $before = 'Not read'
    try {
        $before = & $ReadState
        if (& $TestState $before) {
            $status = if ($PolicyOnly) { 'POLICY CONFIGURED - VERIFY ENFORCEMENT' } else { 'COMPLIANT' }
            Add-Result $Id $Control $before $before $status
            return
        }
        if (-not $Remediate -or -not $PSCmdlet.ShouldProcess($Control, 'Apply configuration fix')) {
            Add-Result $Id $Control $before $before 'OPEN FINDING'
            return
        }
        & $ApplyFix
        $after = & $ReadState
        if (& $TestState $after) {
            $status = if ($PolicyOnly) { 'POLICY CONFIGURED - VERIFY ENFORCEMENT' } else { 'REMEDIATED' }
        } else { $status = 'OPEN FINDING' }
        Add-Result $Id $Control $before $after $status
    } catch {
        Add-Result $Id $Control $before $_.Exception.Message 'REVIEW REQUIRED'
    }
}

Invoke-ControlCheck -Id 'WN11-00-000031' -Control 'BitLocker Pre-Boot PIN Policy' -PolicyOnly -ReadState {
    $values = foreach ($name in @('UseAdvancedStartup', 'UseTPMPIN', 'UseTPMKeyPIN')) {
        $value = Read-RegistryValue $fvePath $name
        if ($null -eq $value) { $value = 'Missing' }
        "$name=$value"
    }
    $values -join '; '
} -TestState {
    param($state)
    $state -eq 'UseAdvancedStartup=1; UseTPMPIN=1; UseTPMKeyPIN=1'
} -ApplyFix {
    foreach ($name in @('UseAdvancedStartup', 'UseTPMPIN', 'UseTPMKeyPIN')) {
        Set-RegistryDword $fvePath $name 1
    }
}

Invoke-ControlCheck -Id 'WN11-00-000032' -Control 'BitLocker Minimum PIN Policy' -PolicyOnly -ReadState {
    $value = Read-RegistryValue $fvePath 'MinimumPIN'
    if ($null -eq $value) { 'Missing' } else { [string]$value }
} -TestState {
    param($state)
    $state -match '^\d+$' -and [int]$state -ge 6
} -ApplyFix { Set-RegistryDword $fvePath 'MinimumPIN' 6 }

Invoke-ControlCheck -Id 'WN11-00-000036' -Control 'Account Lockout Threshold' -ReadState {
    $output = Invoke-NativeChecked 'net.exe' @('accounts')
    if ($output -notmatch '(?m)^\s*Lockout threshold\s*:\s*(.+?)\s*$') {
        throw 'Could not identify lockout threshold; review manually.'
    }
    $Matches[1].Trim()
} -TestState {
    param($state)
    $state -match '^\d+$' -and [int]$state -ge 1 -and [int]$state -le 3
} -ApplyFix {
    Invoke-NativeChecked 'net.exe' @('accounts', '/lockoutthreshold:3') | Out-Null
}

Invoke-ControlCheck -Id 'WN11-SO-000020' -Control 'Restrict Anonymous SAM' -ReadState {
    $value = Read-RegistryValue $lsaPath 'restrictanonymoussam'
    if ($null -eq $value) { 'Missing' } else { [string]$value }
} -TestState { param($state) $state -eq '1' } -ApplyFix {
    Set-RegistryDword $lsaPath 'restrictanonymoussam' 1
}

Invoke-ControlCheck -Id 'WN11-00-000060' -Control 'Admin Account Renamed' -ReadState {
    (Get-LocalAccountByRid 500).Name
} -TestState { param($state) $state -ne 'Administrator' } -ApplyFix {
    Rename-LocalUser -SID (Get-LocalAccountByRid 500).SID -NewName 'LocalAdmin'
}

Invoke-ControlCheck -Id 'WN11-00-000065' -Control 'Guest Account Disabled' -ReadState {
    if ((Get-LocalAccountByRid 501).Enabled) { 'Enabled' } else { 'Disabled' }
} -TestState { param($state) $state -eq 'Disabled' } -ApplyFix {
    Disable-LocalUser -SID (Get-LocalAccountByRid 501).SID
}

Invoke-ControlCheck -Id 'WN11-00-000085' -Control 'Guest Account Renamed' -ReadState {
    (Get-LocalAccountByRid 501).Name
} -TestState { param($state) $state -ne 'Guest' } -ApplyFix {
    Rename-LocalUser -SID (Get-LocalAccountByRid 501).SID -NewName 'LocalGuest'
}

Invoke-ControlCheck -Id 'WN11-AU-000500' -Control 'Audit Logon Events' -ReadState {
    $output = Invoke-NativeChecked 'auditpol.exe' @('/get', '/subcategory:Logon')
    if ($output -notmatch '(?m)^\s*Logon\s+(Success and Failure|Success|Failure|No Auditing)\s*$') {
        throw 'Could not identify effective Logon audit policy; review manually.'
    }
    $Matches[1]
} -TestState {
    param($state)
    $state -eq 'Success and Failure'
} -ApplyFix {
    Invoke-NativeChecked 'auditpol.exe' @('/set', '/subcategory:Logon', '/success:enable', '/failure:enable') | Out-Null
}

# A count of Windows boot loaders alone cannot establish the absence of every alternate OS.
try {
    $bootEntries = Invoke-NativeChecked 'bcdedit.exe' @('/enum', 'all')
    $osCount = ([regex]::Matches($bootEntries, '(?m)^\s*Windows Boot Loader\s*$')).Count
    Add-Result 'WN11-00-000055' 'No Alternate OS' "$osCount Windows boot loader(s)" 'Manual boot configuration and firmware review required' 'REVIEW REQUIRED'
} catch {
    Add-Result 'WN11-00-000055' 'No Alternate OS' 'Not read' $_.Exception.Message 'REVIEW REQUIRED'
}

if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
    throw 'OutputDirectory must be an existing directory.'
}
$csvPath = Join-Path $OutputDirectory "STIG_Remediation_Report_$timestamp.csv"
# CSV generation is intentional in both modes, including -WhatIf.
$report | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
$mode = if ($Remediate) { 'AUDIT + OPTIONAL REMEDIATION' } else { 'AUDIT ONLY' }
Write-Host "$mode complete. Report saved to: $csvPath"
$report | Format-Table -AutoSize

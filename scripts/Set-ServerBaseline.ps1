#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Remediates non-compliant baseline checks, saving a rollback file first.

.DESCRIPTION
    Only checks that currently FAIL are changed. Every change is recorded in a
    rollback JSON file, which can be replayed with -RollbackFile to undo the run.
    Supports -WhatIf and -Confirm. Test on a non-production server first, and
    use -SkipId for settings that don't suit a particular role (for example
    WS-SVC-001 on a print server).

.EXAMPLE
    ./Set-ServerBaseline.ps1 -WhatIf
    ./Set-ServerBaseline.ps1 -SkipId WS-SVC-001 -Confirm:$false
    ./Set-ServerBaseline.ps1 -RollbackFile ./rollback-20261130-101500.json
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Apply')]
param(
    [Parameter(ParameterSetName = 'Apply')]
    [string] $BaselinePath = (Join-Path $PSScriptRoot '../baseline/server-baseline.json'),

    [Parameter(ParameterSetName = 'Apply')]
    [string[]] $Id,

    [Parameter(ParameterSetName = 'Apply')]
    [string[]] $SkipId,

    [Parameter(ParameterSetName = 'Apply')]
    [string] $RollbackDirectory = '.',

    [Parameter(Mandatory, ParameterSetName = 'Rollback')]
    [string] $RollbackFile
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../src/HardeningBaseline/HardeningBaseline.psm1') -Force

if ($PSCmdlet.ParameterSetName -eq 'Rollback') {
    $records = @(Get-Content -Path $RollbackFile -Raw | ConvertFrom-Json)
    $restored = 0
    foreach ($record in $records) {
        # ShouldProcess lives here: -WhatIf/-Confirm don't flow into script modules automatically.
        if ($PSCmdlet.ShouldProcess("$($record.Id) ($($record.Type) $($record.Name))", "Restore previous value '$($record.PreviousValue)'")) {
            $record | Restore-BaselineCheck -Confirm:$false
            $restored++
        }
    }
    Write-Information "Rolled back $restored change(s) from $RollbackFile. A reboot may be required." -InformationAction Continue
    return
}

$definition = Get-BaselineDefinition -Path $BaselinePath
$before = @(Invoke-BaselineAssessment -Definition $definition -Id $Id)
$failing = @($before | Where-Object { -not $_.Compliant -and $SkipId -notcontains $_.Id })

if ($failing.Count -eq 0) {
    Write-Information 'Nothing to remediate: all selected checks are compliant.' -InformationAction Continue
    return
}

$rollbackPath = Join-Path $RollbackDirectory ("rollback-{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
$changes = [System.Collections.Generic.List[object]]::new()

try {
    foreach ($result in $failing) {
        $check = $definition.checks | Where-Object id -eq $result.Id
        $action = "Remediate (currently '$($result.Actual)', expected $($result.Expected))"
        # ShouldProcess lives here: -WhatIf/-Confirm don't flow into script modules automatically.
        if ($PSCmdlet.ShouldProcess("$($result.Id) $($result.Title)", $action)) {
            $record = Set-BaselineCheck -Check $check -Confirm:$false
            if ($record.Applied) {
                $changes.Add($record)
            }
        }
    }
}
finally {
    # Written even if a change fails halfway, so a partial run can still be undone.
    if ($changes.Count -gt 0) {
        $changes | ConvertTo-Json -Depth 4 | Set-Content -Path $rollbackPath -Encoding utf8
        Write-Information "Rollback file: $rollbackPath" -InformationAction Continue
    }
}

if ($changes.Count -gt 0) {
    $after = @(Invoke-BaselineAssessment -Definition $definition -Id $Id)
    $summary = Get-ComplianceSummary -Result $after
    Write-Information ("Applied {0} change(s). Compliance now {1}%. Some settings (LSA, SCHANNEL, SMB) need a reboot to take effect." -f $changes.Count, $summary.Percent) -InformationAction Continue
}

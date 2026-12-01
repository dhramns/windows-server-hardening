Set-StrictMode -Version Latest

$script:SeverityRank = @{ Low = 1; Medium = 2; High = 3; Critical = 4 }

function Get-OptionalProperty {
    <#
    .SYNOPSIS
        Reads an optional property from a JSON-derived object without tripping StrictMode.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $InputObject,
        [Parameter(Mandatory)] [string] $Name,
        [object] $Default = $null
    )

    if ($InputObject.PSObject.Properties.Name -contains $Name) {
        return $InputObject.$Name
    }
    $Default
}

function Get-BaselineDefinition {
    <#
    .SYNOPSIS
        Loads and validates a baseline JSON file.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Path
    )

    $definition = Get-Content -Path $Path -Raw | ConvertFrom-Json

    foreach ($check in $definition.checks) {
        foreach ($field in 'id', 'title', 'severity', 'type', 'name', 'expected') {
            if ($check.PSObject.Properties.Name -notcontains $field) {
                throw "A check in '$Path' is missing the '$field' field."
            }
        }
        if ($check.type -eq 'registry' -and $check.PSObject.Properties.Name -notcontains 'path') {
            throw "Registry check '$($check.id)' is missing 'path'."
        }
        if (-not $script:SeverityRank.ContainsKey([string]$check.severity)) {
            throw "Check '$($check.id)' has unknown severity '$($check.severity)'."
        }
    }

    $duplicates = @($definition.checks | Group-Object -Property id | Where-Object Count -gt 1 | ForEach-Object Name)
    if ($duplicates.Count -gt 0) {
        throw "Duplicate check ids: $($duplicates -join ', ')"
    }

    $definition
}

function Get-RegistryValueSafe {
    <#
    .SYNOPSIS
        Returns a registry value, or $null if the key or value does not exist.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Name
    )

    try {
        Get-ItemPropertyValue -Path $Path -Name $Name -ErrorAction Stop
    }
    catch {
        $null
    }
}

function Compare-BaselineValue {
    <#
    .SYNOPSIS
        Compares an actual value against the expected value using eq, ge, le or in.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Actual,
        [Parameter(Mandatory)] [object] $Expected,
        [ValidateSet('eq', 'ge', 'le', 'in')] [string] $Operator = 'eq'
    )

    if ($null -eq $Actual) {
        return $false
    }

    try {
        switch ($Operator) {
            'eq' { return ("$Actual" -eq "$Expected") }
            'ge' { return ([int64]$Actual -ge [int64]$Expected) }
            'le' { return ([int64]$Actual -le [int64]$Expected) }
            'in' { return (@($Expected | ForEach-Object { "$_" }) -contains "$Actual") }
        }
    }
    catch {
        return $false
    }
    $false
}

function Format-ExpectedValue {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Expected,
        [string] $Operator = 'eq'
    )

    switch ($Operator) {
        'ge' { ">= $Expected" }
        'le' { "<= $Expected" }
        'in' { 'one of ' + (@($Expected) -join ', ') }
        default { "$Expected" }
    }
}

function Test-BaselineCheck {
    <#
    .SYNOPSIS
        Evaluates a single baseline check on the local machine.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [pscustomobject] $Check
    )

    $operator = Get-OptionalProperty -InputObject $Check -Name 'operator' -Default 'eq'
    $actual = $null
    $compliant = $false

    switch ($Check.type) {
        'registry' {
            $actual = Get-RegistryValueSafe -Path $Check.path -Name $Check.name
            $compliant = Compare-BaselineValue -Actual $actual -Expected $Check.expected -Operator $operator
        }
        'service' {
            $service = Get-Service -Name $Check.name -ErrorAction SilentlyContinue
            if ($null -eq $service) {
                $actual = 'NotInstalled'
                $compliant = ("$($Check.expected)" -eq 'Disabled')
            }
            else {
                $actual = [string]$service.StartType
                $compliant = Compare-BaselineValue -Actual $actual -Expected $Check.expected
            }
        }
        'firewallProfile' {
            $fwProfile = Get-NetFirewallProfile -Name $Check.name -ErrorAction SilentlyContinue
            if ($null -ne $fwProfile) {
                $actual = [string]$fwProfile.Enabled
            }
            $compliant = Compare-BaselineValue -Actual $actual -Expected $Check.expected
        }
        default {
            throw "Unsupported check type '$($Check.type)' in $($Check.id)."
        }
    }

    [pscustomobject]@{
        Id        = $Check.id
        Title     = $Check.title
        Category  = Get-OptionalProperty -InputObject $Check -Name 'category' -Default 'General'
        Severity  = $Check.severity
        Type      = $Check.type
        Expected  = Format-ExpectedValue -Expected $Check.expected -Operator $operator
        Actual    = if ($null -eq $actual) { '(not set)' } else { [string]$actual }
        Compliant = [bool]$compliant
        Rationale = Get-OptionalProperty -InputObject $Check -Name 'rationale' -Default ''
    }
}

function Invoke-BaselineAssessment {
    <#
    .SYNOPSIS
        Runs every check in a baseline (optionally filtered by category or id).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [pscustomobject] $Definition,
        [string[]] $Category,
        [string[]] $Id
    )

    $checks = @($Definition.checks)
    if ($Category) {
        $checks = @($checks | Where-Object { $Category -contains $_.category })
    }
    if ($Id) {
        $checks = @($checks | Where-Object { $Id -contains $_.id })
    }

    foreach ($check in $checks) {
        Test-BaselineCheck -Check $check
    }
}

function Get-ComplianceSummary {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Result
    )

    $failed = @($Result | Where-Object { -not $_.Compliant })
    $percent = if ($Result.Count -eq 0) { 100 } else { [math]::Round(100 * ($Result.Count - $failed.Count) / $Result.Count, 1) }

    [pscustomobject]@{
        Total          = $Result.Count
        Compliant      = $Result.Count - $failed.Count
        NonCompliant   = $failed.Count
        Percent        = $percent
        FailedHigh     = @($failed | Where-Object Severity -in 'High', 'Critical').Count
        FailedMedium   = @($failed | Where-Object Severity -eq 'Medium').Count
        FailedLow      = @($failed | Where-Object Severity -eq 'Low').Count
    }
}

function Test-SeverityThreshold {
    <#
    .SYNOPSIS
        True when any non-compliant result is at or above the given severity.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Result,
        [Parameter(Mandatory)] [ValidateSet('Low', 'Medium', 'High', 'Critical')] [string] $MinimumSeverity
    )

    $threshold = $script:SeverityRank[$MinimumSeverity]
    $breaches = @($Result | Where-Object { -not $_.Compliant -and $script:SeverityRank[[string]$_.Severity] -ge $threshold })
    $breaches.Count -gt 0
}

function ConvertTo-BaselineHtmlReport {
    <#
    .SYNOPSIS
        Renders assessment results as a self-contained HTML page.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object[]] $Result,
        [string] $Title = 'Windows Server baseline assessment',
        [string] $ComputerName = $env:COMPUTERNAME
    )

    $summary = Get-ComplianceSummary -Result $Result
    $enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }

    $rows = foreach ($r in ($Result | Sort-Object -Property @{ Expression = 'Compliant' }, @{ Expression = { $script:SeverityRank[[string]$_.Severity] }; Descending = $true }, Id)) {
        $state = if ($r.Compliant) { 'pass' } else { 'fail' }
        $label = if ($r.Compliant) { 'PASS' } else { 'FAIL' }
        "<tr class='$state'><td>$(& $enc $r.Id)</td><td>$(& $enc $r.Title)</td><td>$(& $enc $r.Category)</td>" +
        "<td class='sev-$(([string]$r.Severity).ToLower())'>$(& $enc $r.Severity)</td><td>$(& $enc $r.Expected)</td>" +
        "<td>$(& $enc $r.Actual)</td><td><b>$label</b></td><td class='why'>$(& $enc $r.Rationale)</td></tr>"
    }

    $generated = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'

    @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>$(& $enc $Title)</title>
<style>
  body { font-family: Segoe UI, system-ui, sans-serif; margin: 2rem; color: #1b1f24; }
  h1 { margin-bottom: 0.2rem; }
  .meta { color: #57606a; margin-bottom: 1.5rem; }
  .cards { display: flex; gap: 1rem; margin-bottom: 1.5rem; }
  .card { border: 1px solid #d0d7de; border-radius: 8px; padding: 0.8rem 1.2rem; min-width: 8rem; }
  .card b { display: block; font-size: 1.6rem; }
  table { border-collapse: collapse; width: 100%; font-size: 0.9rem; }
  th, td { border-bottom: 1px solid #d0d7de; padding: 0.45rem 0.6rem; text-align: left; vertical-align: top; }
  th { background: #f6f8fa; }
  tr.fail td:nth-child(7) { color: #cf222e; }
  tr.pass td:nth-child(7) { color: #1a7f37; }
  .sev-high, .sev-critical { color: #cf222e; font-weight: 600; }
  .sev-medium { color: #9a6700; }
  .why { color: #57606a; }
</style>
</head>
<body>
<h1>$(& $enc $Title)</h1>
<div class="meta">$(& $enc $ComputerName) &middot; generated $generated</div>
<div class="cards">
  <div class="card"><b>$($summary.Percent)%</b>compliant</div>
  <div class="card"><b>$($summary.Compliant)/$($summary.Total)</b>checks passed</div>
  <div class="card"><b>$($summary.FailedHigh)</b>high severity failures</div>
  <div class="card"><b>$($summary.FailedMedium)</b>medium</div>
  <div class="card"><b>$($summary.FailedLow)</b>low</div>
</div>
<table>
<thead><tr><th>ID</th><th>Check</th><th>Category</th><th>Severity</th><th>Expected</th><th>Actual</th><th>Result</th><th>Why it matters</th></tr></thead>
<tbody>
$($rows -join [Environment]::NewLine)
</tbody>
</table>
</body>
</html>
"@
}

function Set-BaselineCheck {
    <#
    .SYNOPSIS
        Remediates one check and returns a rollback record describing the previous state.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [pscustomobject] $Check
    )

    $rollback = [pscustomobject]@{
        Id             = $Check.id
        Type           = $Check.type
        Path           = Get-OptionalProperty -InputObject $Check -Name 'path'
        Name           = $Check.name
        ValueType      = Get-OptionalProperty -InputObject $Check -Name 'valueType' -Default 'DWord'
        PreviousExists = $false
        PreviousValue  = $null
        Applied        = $false
    }

    switch ($Check.type) {
        'registry' {
            $value = Get-OptionalProperty -InputObject $Check -Name 'remediationValue' -Default $Check.expected
            $previous = Get-RegistryValueSafe -Path $Check.path -Name $Check.name
            $rollback.PreviousExists = ($null -ne $previous)
            $rollback.PreviousValue = $previous

            if ($PSCmdlet.ShouldProcess("$($Check.path)\$($Check.name)", "Set registry value to $value")) {
                if (-not (Test-Path -Path $Check.path)) {
                    New-Item -Path $Check.path -Force | Out-Null
                }
                New-ItemProperty -Path $Check.path -Name $Check.name -Value $value -PropertyType $rollback.ValueType -Force | Out-Null
                $rollback.Applied = $true
            }
        }
        'service' {
            $service = Get-Service -Name $Check.name -ErrorAction SilentlyContinue
            if ($null -eq $service) {
                return $rollback
            }
            $rollback.PreviousExists = $true
            $rollback.PreviousValue = [string]$service.StartType

            if ($PSCmdlet.ShouldProcess($Check.name, "Set service startup type to $($Check.expected) and stop it")) {
                Set-Service -Name $Check.name -StartupType $Check.expected
                if ($Check.expected -eq 'Disabled') {
                    Stop-Service -Name $Check.name -Force -ErrorAction SilentlyContinue
                }
                $rollback.Applied = $true
            }
        }
        'firewallProfile' {
            $fwProfile = Get-NetFirewallProfile -Name $Check.name
            $rollback.PreviousExists = $true
            $rollback.PreviousValue = [string]$fwProfile.Enabled

            if ($PSCmdlet.ShouldProcess("$($Check.name) firewall profile", "Set Enabled = $($Check.expected)")) {
                Set-NetFirewallProfile -Name $Check.name -Enabled $Check.expected
                $rollback.Applied = $true
            }
        }
        default {
            throw "Unsupported check type '$($Check.type)' in $($Check.id)."
        }
    }

    $rollback
}

function Restore-BaselineCheck {
    <#
    .SYNOPSIS
        Puts a setting back to the state captured by Set-BaselineCheck.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline)] [pscustomobject] $Rollback
    )

    process {
        if (-not $Rollback.Applied) {
            return
        }

        switch ($Rollback.Type) {
            'registry' {
                if ($Rollback.PreviousExists) {
                    if ($PSCmdlet.ShouldProcess("$($Rollback.Path)\$($Rollback.Name)", "Restore value $($Rollback.PreviousValue)")) {
                        New-ItemProperty -Path $Rollback.Path -Name $Rollback.Name -Value $Rollback.PreviousValue -PropertyType $Rollback.ValueType -Force | Out-Null
                    }
                }
                elseif ($PSCmdlet.ShouldProcess("$($Rollback.Path)\$($Rollback.Name)", 'Remove value (did not exist before)')) {
                    Remove-ItemProperty -Path $Rollback.Path -Name $Rollback.Name -ErrorAction SilentlyContinue
                }
            }
            'service' {
                if ($PSCmdlet.ShouldProcess($Rollback.Name, "Restore startup type $($Rollback.PreviousValue)")) {
                    Set-Service -Name $Rollback.Name -StartupType $Rollback.PreviousValue
                }
            }
            'firewallProfile' {
                if ($PSCmdlet.ShouldProcess("$($Rollback.Name) firewall profile", "Restore Enabled = $($Rollback.PreviousValue)")) {
                    Set-NetFirewallProfile -Name $Rollback.Name -Enabled $Rollback.PreviousValue
                }
            }
        }
    }
}

Export-ModuleMember -Function Get-BaselineDefinition, Get-RegistryValueSafe, Compare-BaselineValue, Test-BaselineCheck,
    Invoke-BaselineAssessment, Get-ComplianceSummary, Test-SeverityThreshold, ConvertTo-BaselineHtmlReport,
    Set-BaselineCheck, Restore-BaselineCheck

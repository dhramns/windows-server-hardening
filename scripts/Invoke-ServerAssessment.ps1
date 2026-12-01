<#
.SYNOPSIS
    Assesses this server against the hardening baseline and writes CSV, JSON and HTML reports.

.DESCRIPTION
    Read-only. Safe to run on production servers. Use -FailOnSeverity in pipelines
    or scheduled tasks to return exit code 1 when serious findings exist.

.EXAMPLE
    ./Invoke-ServerAssessment.ps1 -OutputDirectory C:\Reports -FailOnSeverity High
#>
[CmdletBinding()]
param(
    [string] $BaselinePath = (Join-Path $PSScriptRoot '../baseline/server-baseline.json'),
    [string] $OutputDirectory = './reports',
    [string[]] $Category,
    [ValidateSet('None', 'Low', 'Medium', 'High', 'Critical')]
    [string] $FailOnSeverity = 'None'
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../src/HardeningBaseline/HardeningBaseline.psm1') -Force

$definition = Get-BaselineDefinition -Path $BaselinePath
$results = @(Invoke-BaselineAssessment -Definition $definition -Category $Category)
$summary = Get-ComplianceSummary -Result $results

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$base = Join-Path $OutputDirectory "baseline-$($env:COMPUTERNAME)-$stamp"

$results | Export-Csv -Path "$base.csv" -NoTypeInformation
$results | ConvertTo-Json -Depth 4 | Set-Content -Path "$base.json" -Encoding utf8
ConvertTo-BaselineHtmlReport -Result $results -Title $definition.name | Set-Content -Path "$base.html" -Encoding utf8

$results | Sort-Object Compliant, Id | Format-Table -AutoSize Id, Severity, Compliant, Expected, Actual, Title | Out-String | Write-Information -InformationAction Continue
Write-Information ("{0}% compliant ({1}/{2}). High: {3}, Medium: {4}, Low: {5} failing. Reports: {6}.*" -f `
    $summary.Percent, $summary.Compliant, $summary.Total, $summary.FailedHigh, $summary.FailedMedium, $summary.FailedLow, $base) -InformationAction Continue

if ($FailOnSeverity -ne 'None' -and (Test-SeverityThreshold -Result $results -MinimumSeverity $FailOnSeverity)) {
    Write-Error "Non-compliant checks at or above '$FailOnSeverity' severity." -ErrorAction Continue
    exit 1
}

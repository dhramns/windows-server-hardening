# Rolling the baseline out safely

Hardening breaks things when it's applied all at once. This is the order I use.

## 1. Measure (read-only)
Run `Invoke-ServerAssessment.ps1` across the estate, through a scheduled task, Azure Run Command or Arc, and collect the CSVs. That gives you a compliance number to improve on and shows which servers are outliers.

## 2. Find the exceptions
Some checks conflict with a server's role:

| Check | Typical exception |
|---|---|
| `WS-SVC-001` Print Spooler | Print servers, and RDS hosts that need printer redirection |
| `WS-LSA-002` NTLMv2 only | Legacy apps or appliances that still use NTLMv1. Audit NTLM first (event 4624 with `LmPackageName`) |
| `WS-TLS-002/003` TLS 1.0/1.1 | Old .NET Framework apps without `SchUseStrongCrypto`, and old SQL clients |
| `WS-SMB-002` SMB signing | Very old NAS devices or scanners |

Record exceptions per server group and pass them with `-SkipId`.

## 3. Pilot
Apply to one non-production server in each tier (`Set-ServerBaseline.ps1 -WhatIf` first, then for real), reboot, and run application smoke tests. Keep the rollback JSON.

## 4. Enforce with Group Policy
For domain-joined servers, Group Policy is the source of truth. Put these settings into a tiered GPO (Tier 0 / Tier 1 / Tier 2) and use this script for **drift detection** rather than ongoing enforcement.

## 5. Report continuously
Defender for Cloud's *"Vulnerabilities in security configuration on your Windows machines should be remediated"* recommendation (Azure Machine Configuration) covers a similar baseline. Use it for portfolio-wide visibility, and this repo for fast, scriptable, explainable checks.

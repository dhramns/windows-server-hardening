# Windows Server Hardening Baseline

[![ci](https://github.com/dhramns/windows-server-hardening/actions/workflows/ci.yml/badge.svg)](https://github.com/dhramns/windows-server-hardening/actions/workflows/ci.yml)
![PowerShell](https://img.shields.io/badge/PowerShell-7.x-5391FE?logo=powershell)
![Windows Server](https://img.shields.io/badge/Windows%20Server-2022%20%7C%202025-0078D6?logo=windows)

A **data-driven** security baseline for Windows Server member servers. The checks live in one JSON file, and PowerShell assesses them, reports on them, and remediates **with automatic rollback**.

Every check says *why* it matters, so the report is useful to someone who doesn't already know the CIS benchmark by heart.

## What it checks (27 controls)

| Category | Examples |
|---|---|
| Network | SMBv1 off, SMB signing (server and client), LLMNR off, source routing off |
| Credentials | No LM hashes, NTLMv2 only, LSA protection (RunAsPPL), WDigest off, anonymous enumeration blocked |
| Cryptography | SSL 3.0, TLS 1.0 and TLS 1.1 disabled server-side |
| Remote access | RDP with NLA, high encryption, TLS security layer |
| Privilege | UAC on, admin consent prompt on the secure desktop |
| Logging | PowerShell script block logging, command line in 4688 events, Security log ≥ 192 MB |
| Services / firewall | Print Spooler disabled, all three firewall profiles on |

The full list, with rationale, is in [`baseline/server-baseline.json`](baseline/server-baseline.json).

## Usage

```powershell
# 1. Assess (read-only): console summary plus CSV, JSON and HTML reports
./scripts/Invoke-ServerAssessment.ps1 -OutputDirectory C:\Reports

# Gate a pipeline or scheduled task on serious findings
./scripts/Invoke-ServerAssessment.ps1 -FailOnSeverity High

# 2. Preview remediation
./scripts/Set-ServerBaseline.ps1 -WhatIf

# 3. Remediate (skipping role-specific exceptions); writes rollback-<timestamp>.json
./scripts/Set-ServerBaseline.ps1 -SkipId WS-SVC-001

# 4. Undo
./scripts/Set-ServerBaseline.ps1 -RollbackFile .\rollback-20261130-101500.json
```

## How it works

```mermaid
flowchart LR
  J[server-baseline.json<br/>27 checks] --> A[Invoke-BaselineAssessment]
  A --> R{Compliant?}
  R -->|report| H[HTML / CSV / JSON]
  R -->|fail| S[Set-BaselineCheck]
  S --> B[(rollback.json<br/>previous values)]
  B -->|-RollbackFile| U[Restore-BaselineCheck]
```

- **Adding a control means adding JSON, not code.** Supported check types are `registry` (with `eq`, `ge`, `le` and `in` operators), `service` and `firewallProfile`.
- **Only failing checks are touched.** The previous value, or the fact that the value didn't exist, is saved *before* each change. The rollback file is written even if a run fails halfway through.
- **`-WhatIf` and `-Confirm` are handled in the script itself**, because preference variables don't flow into script modules. That's a classic PowerShell trap.

## Testing

- **Pester** unit tests mock the registry, services and firewall, and cover operators, the WhatIf path, rollback capture and HTML encoding.
- **CI runs on `windows-latest`**, which is a real Windows Server. It lints with PSScriptAnalyzer, runs the tests, then **assesses the runner itself** and uploads the HTML report as an artifact. That's a nice way to see how a stock image scores.

## Rolling out

See [docs/rollout-guide.md](docs/rollout-guide.md): measure, then list exceptions, pilot, enforce with tiered GPOs, and report continuously alongside Defender for Cloud.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/HardeningBaseline/HardeningBaseline.psm1') -Force
    $baselinePath = Join-Path $PSScriptRoot '../baseline/server-baseline.json'

    function New-TestCheck {
        param([hashtable] $Override = @{})
        $check = @{
            id = 'T-001'; title = 'Test check'; category = 'Test'; severity = 'High'
            type = 'registry'; path = 'HKLM:\SOFTWARE\Test'; name = 'Value'
            expected = 1; operator = 'eq'; valueType = 'DWord'; rationale = 'because'
        }
        foreach ($k in $Override.Keys) { $check[$k] = $Override[$k] }
        [pscustomobject]$check
    }
}

Describe 'Baseline definition file' {
    It 'loads, validates and has unique ids' {
        $definition = Get-BaselineDefinition -Path $baselinePath

        @($definition.checks).Count | Should -BeGreaterOrEqual 20
        @($definition.checks.id | Select-Object -Unique).Count | Should -Be @($definition.checks).Count
    }

    It 'rejects duplicate ids' {
        $tmp = Join-Path $TestDrive 'dupes.json'
        @{ name = 'x'; checks = @((New-TestCheck), (New-TestCheck)) } | ConvertTo-Json -Depth 4 | Set-Content $tmp

        { Get-BaselineDefinition -Path $tmp } | Should -Throw '*Duplicate*'
    }
}

Describe 'Compare-BaselineValue' {
    It '<Actual> <Operator> <Expected> is <Result>' -ForEach @(
        @{ Actual = 1;      Expected = 1;       Operator = 'eq'; Result = $true }
        @{ Actual = 0;      Expected = 1;       Operator = 'eq'; Result = $false }
        @{ Actual = 2;      Expected = 1;       Operator = 'ge'; Result = $true }
        @{ Actual = 196607; Expected = 196608;  Operator = 'ge'; Result = $false }
        @{ Actual = 3;      Expected = 5;       Operator = 'le'; Result = $true }
        @{ Actual = 2;      Expected = @(1, 2); Operator = 'in'; Result = $true }
        @{ Actual = 0;      Expected = @(1, 2); Operator = 'in'; Result = $false }
        @{ Actual = 'abc';  Expected = 1;       Operator = 'ge'; Result = $false }
    ) {
        Compare-BaselineValue -Actual $Actual -Expected $Expected -Operator $Operator | Should -Be $Result
    }

    It 'treats a missing value as non-compliant' {
        Compare-BaselineValue -Actual $null -Expected 0 | Should -BeFalse
    }
}

Describe 'Test-BaselineCheck' {
    It 'passes a registry check with the expected value' {
        Mock -ModuleName HardeningBaseline Get-RegistryValueSafe { 1 }

        $r = Test-BaselineCheck -Check (New-TestCheck)

        $r.Compliant | Should -BeTrue
        $r.Actual | Should -Be '1'
    }

    It 'fails a registry check when the value is missing' {
        Mock -ModuleName HardeningBaseline Get-RegistryValueSafe { $null }

        $r = Test-BaselineCheck -Check (New-TestCheck)

        $r.Compliant | Should -BeFalse
        $r.Actual | Should -Be '(not set)'
    }

    It 'passes a disabled service' {
        Mock -ModuleName HardeningBaseline Get-Service { [pscustomobject]@{ StartType = 'Disabled' } }

        $r = Test-BaselineCheck -Check (New-TestCheck @{ type = 'service'; name = 'Spooler'; expected = 'Disabled' })

        $r.Compliant | Should -BeTrue
    }

    It 'treats an uninstalled service as compliant when it should be disabled' {
        Mock -ModuleName HardeningBaseline Get-Service { $null }

        $r = Test-BaselineCheck -Check (New-TestCheck @{ type = 'service'; name = 'Spooler'; expected = 'Disabled' })

        $r.Compliant | Should -BeTrue
        $r.Actual | Should -Be 'NotInstalled'
    }

    It 'fails a disabled firewall profile' {
        Mock -ModuleName HardeningBaseline Get-NetFirewallProfile { [pscustomobject]@{ Enabled = 'False' } }

        $r = Test-BaselineCheck -Check (New-TestCheck @{ type = 'firewallProfile'; name = 'Public'; expected = 'True' })

        $r.Compliant | Should -BeFalse
    }
}

Describe 'Test-SeverityThreshold' {
    It 'only trips on failures at or above the threshold' {
        $results = @(
            [pscustomobject]@{ Id = 'a'; Severity = 'Low'; Compliant = $false }
            [pscustomobject]@{ Id = 'b'; Severity = 'High'; Compliant = $true }
        )

        Test-SeverityThreshold -Result $results -MinimumSeverity Medium | Should -BeFalse
        Test-SeverityThreshold -Result $results -MinimumSeverity Low | Should -BeTrue
    }
}

Describe 'Set-BaselineCheck' {
    BeforeEach {
        Mock -ModuleName HardeningBaseline Get-RegistryValueSafe { 0 }
        Mock -ModuleName HardeningBaseline Test-Path { $true }
        Mock -ModuleName HardeningBaseline New-Item { }
        Mock -ModuleName HardeningBaseline New-ItemProperty { }
    }

    It 'changes nothing with -WhatIf' {
        $record = Set-BaselineCheck -Check (New-TestCheck) -WhatIf

        Should -Invoke -ModuleName HardeningBaseline New-ItemProperty -Times 0 -Exactly
        $record.Applied | Should -BeFalse
    }

    It 'writes the value and records the previous one for rollback' {
        $record = Set-BaselineCheck -Check (New-TestCheck) -Confirm:$false

        Should -Invoke -ModuleName HardeningBaseline New-ItemProperty -Times 1 -Exactly -ParameterFilter { $Value -eq 1 }
        $record.Applied | Should -BeTrue
        $record.PreviousExists | Should -BeTrue
        $record.PreviousValue | Should -Be 0
    }

    It 'uses remediationValue when the expected value is a set' {
        $check = New-TestCheck @{ expected = @(1, 2); operator = 'in'; remediationValue = 2 }

        Set-BaselineCheck -Check $check -Confirm:$false | Out-Null

        Should -Invoke -ModuleName HardeningBaseline New-ItemProperty -Times 1 -Exactly -ParameterFilter { $Value -eq 2 }
    }
}

Describe 'ConvertTo-BaselineHtmlReport' {
    It 'HTML-encodes values and shows the score' {
        $results = @([pscustomobject]@{
                Id = 'X-1'; Title = '<script>'; Category = 'c'; Severity = 'High'; Expected = '1'
                Actual = '0'; Compliant = $false; Rationale = 'r'
            })

        $html = ConvertTo-BaselineHtmlReport -Result $results -ComputerName 'SRV01'

        $html | Should -Match '&lt;script&gt;'
        $html | Should -Not -Match '<script>'
        $html | Should -Match '0%'
    }
}

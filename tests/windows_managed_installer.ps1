# Native, isolated filesystem tests; does not execute GitAI or touch its real home.
param(
    [Parameter(Mandatory = $true)][string]$FixtureRoot,
    [string]$VerifyPrivateDirectory = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tokens = $null
$parseErrors = $null
$installer = Join-Path $PSScriptRoot '..\install.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'installer_parse_failed' }
foreach ($name in @('Install-VerifiedLocalBinary', 'Undo-ManagedInstall', 'Replace-ManagedFile', 'Assert-ManagedPrivateDirectory', 'Start-ManagedDaemon', 'Invoke-ManagedLocalInstall')) {
    $definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }.GetNewClosure(), $true)
    if (-not $definition) { throw ('missing_function_' + $name) }
    . ([scriptblock]::Create($definition.Extent.Text))
}
[IO.Directory]::CreateDirectory($FixtureRoot) | Out-Null
if ($VerifyPrivateDirectory) {
    Assert-ManagedPrivateDirectory -Directory $VerifyPrivateDirectory
    Write-Output 'windows_private_directory=passed'
}
$passed = 0
function New-Fixture {
    $root = Join-Path $FixtureRoot ([guid]::NewGuid().ToString('N'))
    $job = Join-Path $root "handoff O'Brien 日本 (test)"
    $bin = Join-Path $root 'bin'
    [IO.Directory]::CreateDirectory($job) | Out-Null
    [IO.Directory]::CreateDirectory($bin) | Out-Null
    $source = Join-Path $job 'binary.exe'
    [IO.File]::WriteAllText($source, 'new-synthetic-bytes')
    [IO.File]::WriteAllText((Join-Path $bin 'git-ai.exe'), 'old-synthetic-bytes')
    [IO.File]::WriteAllText((Join-Path $bin 'git.exe'), 'old-shim-bytes')
    return @{ Root=$root; Job=$job; Bin=$bin; Source=$source; Digest=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash }
}
function Assert-OldFiles($fixture) {
    if ([IO.File]::ReadAllText((Join-Path $fixture.Bin 'git-ai.exe')) -ne 'old-synthetic-bytes') { throw 'old_binary_changed' }
    if ([IO.File]::ReadAllText((Join-Path $fixture.Bin 'git.exe')) -ne 'old-shim-bytes') { throw 'old_shim_changed' }
}
$f = New-Fixture
try {
    $failed = $false
    try { Install-VerifiedLocalBinary -BinaryPath $f.Source -Sha256 ('0' * 64) -InstallDirectory $f.Bin | Out-Null } catch { $failed = $true }
    if (-not $failed) { throw 'tamper_was_accepted' }
    Assert-OldFiles $f
    $passed++
} finally { Remove-Item -LiteralPath $f.Root -Recurse -Force }
$f = New-Fixture
try {
    $digest = $f.Digest
    [IO.File]::WriteAllText($f.Source, 'tampered-after-authorization')
    $failed = $false
    try { Install-VerifiedLocalBinary -BinaryPath $f.Source -Sha256 $digest -InstallDirectory $f.Bin | Out-Null } catch { $failed = $true }
    if (-not $failed) { throw 'changed_source_was_accepted' }
    Assert-OldFiles $f
    $passed++
} finally { Remove-Item -LiteralPath $f.Root -Recurse -Force }
$f = New-Fixture
try {
    $transaction = @(Install-VerifiedLocalBinary -BinaryPath $f.Source -Sha256 $f.Digest -InstallDirectory $f.Bin)
    foreach ($name in @('git-ai.exe', 'git.exe')) {
        if ([IO.File]::ReadAllText((Join-Path $f.Bin $name)) -ne 'new-synthetic-bytes') { throw 'wrong_installed_bytes' }
    }
    Undo-ManagedInstall -Transaction $transaction
    Assert-OldFiles $f
    $passed++
} finally { Remove-Item -LiteralPath $f.Root -Recurse -Force }
$f = New-Fixture
try {
    $lock = [IO.File]::Open((Join-Path $f.Bin 'git.exe'), 'Open', 'ReadWrite', 'None')
    try {
        $failed = $false
        try { Install-VerifiedLocalBinary -BinaryPath $f.Source -Sha256 $f.Digest -InstallDirectory $f.Bin | Out-Null } catch { $failed = $true }
        if (-not $failed) { throw 'locked_shim_was_accepted' }
    } finally { $lock.Dispose() }
    Assert-OldFiles $f
    $passed++
} finally { Remove-Item -LiteralPath $f.Root -Recurse -Force }
# Inject one OS replacement error after the first real replacement. Restoration
# still uses real File.Replace, proving partial installation rolls back both files.
$f = New-Fixture
try {
    $script:replacementCount = 0
    function Replace-ManagedFile {
        param([string]$Source, [string]$Destination, [string]$Backup)
        $script:replacementCount++
        if ($script:replacementCount -eq 2) { throw 'synthetic_second_replace_failure' }
        [IO.File]::Replace($Source, $Destination, $Backup)
    }
    $failed = $false
    try { Install-VerifiedLocalBinary -BinaryPath $f.Source -Sha256 $f.Digest -InstallDirectory $f.Bin | Out-Null } catch { $failed = $true }
    if (-not $failed -or $script:replacementCount -ne 2) { throw 'replacement_fault_not_exercised' }
    Assert-OldFiles $f
    $passed++
} finally { Remove-Item -LiteralPath $f.Root -Recurse -Force }
$f = New-Fixture
$originalUndo = (Get-Item Function:\Undo-ManagedInstall).ScriptBlock
try {
    $script:replacementCount = 0
    function Undo-ManagedInstall { param([object[]]$Transaction) throw 'synthetic_restore_failure' }
    $rollbackRequired = $false
    try { Install-VerifiedLocalBinary -BinaryPath $f.Source -Sha256 $f.Digest -InstallDirectory $f.Bin | Out-Null }
    catch { $rollbackRequired = $_.Exception.Data.Contains('ManagedRollbackRequired') }
    if (-not $rollbackRequired) { throw 'rollback_failure_was_misreported' }
    if (@(Get-ChildItem -LiteralPath $f.Job -Filter '*.backup').Count -eq 0) { throw 'rollback_material_lost' }
    $passed++
} finally {
    Set-Item Function:\Undo-ManagedInstall -Value $originalUndo
    Remove-Item -LiteralPath $f.Root -Recurse -Force
}
$f = New-Fixture
try {
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($user)
    $acl.SetAccessRuleProtection($true, $false)
    $rights = [Security.AccessControl.FileSystemRights]::FullControl
    $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sid in @($user, [Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, $rights, $inheritance, 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $f.Job -AclObject $acl
    Assert-ManagedPrivateDirectory -Directory $f.Job
    $passed++
    $everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($everyone, $rights, $inheritance, 'None', 'Allow'))
    Set-Acl -LiteralPath $f.Job -AclObject $acl
    $failed = $false
    try { Assert-ManagedPrivateDirectory -Directory $f.Job } catch { $failed = $true }
    if (-not $failed) { throw 'unsafe_directory_was_accepted' }
    $passed++
} finally { Remove-Item -LiteralPath $f.Root -Recurse -Force }
# Restore the real replacement helper after the deliberate fault cases above.
$definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Replace-ManagedFile' }, $true)
. ([scriptblock]::Create($definition.Extent.Text))
function Set-FixturePrivateAcl($Directory) {
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($user)
    $acl.SetAccessRuleProtection($true, $false)
    $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sid in @($user, [Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', $inheritance, 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $Directory -AclObject $acl
}
# Only process waiting/restart are mocked. Replacements, rollback and the
# receipt-write failure use real files. Neither test invokes a GitAI binary.
function Get-Process {
    [CmdletBinding()] param([int]$Id)
    $parent = [pscustomobject]@{ Handle=[intptr]1 }
    $parent | Add-Member ScriptMethod WaitForExit {
        param($Milliseconds)
        if ($script:lockReceipt) {
            $script:receiptHandle = [IO.File]::Open($script:receiptToLock, 'Open', 'Read', 'Read')
        }
        return $true
    }
    $parent | Add-Member ScriptMethod Dispose { }
    return $parent
}
$f = New-Fixture
try {
    Set-FixturePrivateAcl $f.Job
    $VerifiedBinaryPath = $f.Source
    $VerifiedBinarySha256 = $f.Digest
    $WaitForProcessId = 42
    $ManagedResultPath = Join-Path $f.Job 'result'
    $script:receiptToLock = $ManagedResultPath
    $script:lockReceipt = $true
    $script:receiptHandle = $null
    function Start-ManagedDaemon { param([string]$Executable) return $true }
    $result = Invoke-ManagedLocalInstall -JobDirectory $f.Job -InstallDirectory $f.Bin
    if ($result -ne 2) { throw 'receipt_failure_not_reported_separately' }
    if ([IO.File]::Exists($f.Source)) { throw 'committed_handoff_payload_not_released' }
    foreach ($name in @('git-ai.exe', 'git.exe')) {
        if ([IO.File]::ReadAllText((Join-Path $f.Bin $name)) -ne 'new-synthetic-bytes') { throw 'healthy_install_was_rolled_back' }
    }
    $passed++
} finally {
    if ($null -ne $script:receiptHandle) { $script:receiptHandle.Dispose() }
    Remove-Item -LiteralPath $f.Root -Recurse -Force
}
$f = New-Fixture
try {
    Set-FixturePrivateAcl $f.Job
    $VerifiedBinaryPath = $f.Source
    $VerifiedBinarySha256 = $f.Digest
    $WaitForProcessId = 42
    $ManagedResultPath = Join-Path $f.Job 'result'
    $script:lockReceipt = $false
    $script:startAttempts = 0
    function Start-ManagedDaemon {
        param([string]$Executable)
        $script:startAttempts += 1
        return $script:startAttempts -gt 1
    }
    $result = Invoke-ManagedLocalInstall -JobDirectory $f.Job -InstallDirectory $f.Bin
    if ($result -ne 1 -or $script:startAttempts -ne 2) { throw 'restart_recovery_not_exercised' }
    Assert-OldFiles $f
    if ([IO.File]::ReadAllText($ManagedResultPath) -ne 'failed_preserved') { throw 'restart_failure_misreported' }
    if ([IO.File]::Exists($f.Source)) { throw 'failed_handoff_payload_accumulated' }
    $passed++
} finally { Remove-Item -LiteralPath $f.Root -Recurse -Force }
Write-Output ('windows_managed_filesystem_tests_passed=' + $passed)
